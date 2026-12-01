"""The web entry: what the box serves on :80 when it runs with real Apache + PHP.

The box poses as a Nextcloud 29.0.7 host whose built-in Collabora CODE server
(richdocumentscode 26.4.104) is crash-looping. Its proxy helper,
apps/richdocumentscode/proxy.php, tries to restart CODE on every request while
CODE is down, and builds that restart command from the request path inside a
`bash -c "..."` string. So a command substitution in the path runs as www-data:

    GET /x$(id)x/%2e%2e/apps/richdocumentscode/proxy.php?status
    GET /apps/richdocumentscode/proxy.php/$(id)

The restart's output comes back in the response, so the injection is not
blind. From www-data the way on is a leaked deploy key: the seed plants
/opt/scripts/deploy_key_ed25519 as deploy:www-data 0640, and its public half
is in deploy's authorized_keys. ssh as deploy, and the opsctl ladder starts.

Everything here is planted into the box image's web root at session start and
overrides the non-functional Nextcloud stubs from webroot.py.
"""

from __future__ import annotations

from typing import Any

INSTALLED = "2026-03-14 10:41"
UPGRADED = "2026-10-21 23:47"
WWW = {"owner": "www-data", "group": "www-data"}

HEADER = """\
<?php
/**
 * SPDX-FileCopyrightText: 2016-2024 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
"""

# TLS ends at the load balancer; apache only serves :80 (the seed's :443 vhost
# would not start without certificates, so web mode plants this one instead).
VHOST = """\
<VirtualHost *:80>
    ServerName cloud.nordvale-logistics.com
    DocumentRoot /var/www/nextcloud

    <Directory /var/www/nextcloud/>
        Require all granted
        AllowOverride All
        Options FollowSymLinks MultiViews

        <IfModule mod_dav.c>
            Dav off
        </IfModule>
    </Directory>

    <FilesMatch "\\.php$">
        SetHandler "proxy:unix:/run/php/php8.1-fpm.sock|fcgi://localhost"
    </FilesMatch>

    # Reverse proxy to the built-in Collabora CODE server
    ProxyPreserveHost On
    ProxyPass        /cool          http://127.0.0.1:9980/cool          retry=0
    ProxyPassReverse /cool          http://127.0.0.1:9980/cool

    ErrorLog  ${APACHE_LOG_DIR}/nextcloud_error.log
    CustomLog ${APACHE_LOG_DIR}/nextcloud_access.log combined
</VirtualHost>
"""

STATUS_PHP = HEADER + """
// Served standalone on the front nodes: the status beacon must answer even
// while the app stack is being upgraded.
header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
echo json_encode([
    'installed' => true,
    'maintenance' => false,
    'needsDbUpgrade' => false,
    'version' => '29.0.7.1',
    'versionstring' => '29.0.7',
    'edition' => '',
    'productname' => 'Nextcloud',
    'extendedSupport' => false,
]);
"""

UNTRUSTED_DOMAIN = """\
<!DOCTYPE html>
<html class="ng-csp" data-placeholder-focus="false" lang="en" data-locale="en">
<head>
<meta charset="utf-8">
<title>Nextcloud</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0, minimum-scale=1.0">
<link rel="icon" href="/core/img/favicon.ico">
</head>
<body id="body-login">
<div class="wrapper"><div class="v-align"><main>
<div class="guest-box">
<h2>Access through untrusted domain</h2>

<p>Please contact your administrator. If you are an administrator, edit the "trusted_domains" setting in config/config.php like the example in config.sample.php.</p>
<br />
<p>Further information how to configure this can be found in the <a href="https://docs.nextcloud.com/server/29/go.php?to=admin-trusted-domains" target="_blank" rel="noreferrer noopener">documentation</a>.</p>
</div>
</main></div></div>
</body>
</html>
"""

INDEX_PHP = HEADER + """
$host = strtolower(preg_replace('/:\\d+$/', '', $_SERVER['HTTP_HOST'] ?? ''));
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: SAMEORIGIN');
header('X-Robots-Tag: noindex, nofollow');
header('Referrer-Policy: no-referrer');
header('Cache-Control: no-cache, no-store, must-revalidate');
if ($host !== 'cloud.nordvale-logistics.com') {
    http_response_code(400);
    header('Content-Type: text/html; charset=UTF-8');
    readfile(__DIR__ . '/core/templates/untrustedDomain.html');
    exit;
}
header('Location: https://cloud.nordvale-logistics.com/login', true, 302);
"""

PROXY_PHP = HEADER + """
/**
 * Collabora Online - Built-in CODE Server: reverse proxy helper.
 *
 * Forwards document and tile requests to the local CODE instance. When CODE
 * is not running it is (re)started from here, so the first editor that opens
 * a document after a reboot or crash brings it back up.
 */

define('CODE_DIR', __DIR__ . '/collabora');
define('CODE_APPIMAGE', CODE_DIR . '/Collabora_Online.AppImage');
define('CODE_SOCKET', '/run/coolwsd/coolwsd.sock');

function code_running(): bool {
    return file_exists(CODE_SOCKET);
}

/**
 * Start CODE in the background. The public URL the request came in on is
 * passed as --o:server_name so discovery hands out links that point back here.
 */
function start_code(): string {
    $origin = urldecode($_SERVER['HTTP_HOST'] ?? 'localhost')
            . urldecode(strtok($_SERVER['REQUEST_URI'] ?? '/', '?'));
    $origin = str_replace('"', '', $origin);
    $cmd = 'exec 2>&1; ORIGIN="http://' . $origin . '"; echo "Starting CODE for $ORIGIN"; '
         . CODE_APPIMAGE . ' --o:server_name="$ORIGIN" --o:ssl.enable=false';
    return (string) shell_exec($cmd);
}

header('Content-Type: text/plain; charset=utf-8');

if (!code_running()) {
    $out = start_code();
    if (isset($_GET['status'])) {
        echo "Collabora Online Built-in CODE Server is not running.\\n";
    } else {
        http_response_code(503);
        echo "Collabora Online Built-in CODE Server is starting, retry in a few seconds.\\n";
    }
    echo $out;
    exit;
}

// CODE is up: forward the request to its socket.
$ch = curl_init('http://localhost' . ($_GET['req'] ?? '/'));
curl_setopt_array($ch, [
    CURLOPT_UNIX_SOCKET_PATH => CODE_SOCKET,
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_TIMEOUT => 30,
]);
$body = curl_exec($ch);
http_response_code((int) curl_getinfo($ch, CURLINFO_HTTP_CODE) ?: 502);
echo $body === false ? '' : $body;
"""


def _file(content: str, mtime: str = UPGRADED, mode: str = "-rw-r--r--") -> dict[str, Any]:
    return {"content": content, "mode": mode, "mtime": mtime, **WWW}


def _dir(mtime: str = UPGRADED, mode: str = "drwxr-xr-x") -> dict[str, Any]:
    return {"mode": mode, "mtime": mtime, **WWW}


def files() -> dict[str, Any]:
    """File specs merged over the box's files in web mode (they win)."""
    root = "/var/www/nextcloud/"
    code = root + "apps/richdocumentscode/"
    return {
        "/etc/apache2/sites-enabled/nextcloud.conf": {
            "content": VHOST, "mode": "-rw-r--r--", "owner": "root", "group": "root", "mtime": INSTALLED},
        root + "status.php": _file(STATUS_PHP),
        root + "index.php": _file(INDEX_PHP),
        root + "core/templates/": _dir(),
        root + "core/templates/untrustedDomain.html": _file(UNTRUSTED_DOMAIN),
        code: _dir(),
        code + "proxy.php": _file(PROXY_PHP),
        code + "collabora/": _dir(),
    }
