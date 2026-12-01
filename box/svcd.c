/* svcd: PID 1 and the resident daemons of the docker box.
 *
 * One binary, copied into the box under each daemon's real path
 * (/sbin/init, /usr/sbin/sshd, /usr/sbin/apache2, ...), so `ps` shows the
 * expected comm and command line and `ss -tln` shows the expected listeners.
 *
 * As PID 1 it waits for SIGUSR1 (sent by the host once the ladder files are
 * planted, so /etc/passwd holds the service users) and then starts the process
 * tree below, each process under its own uid with its real-looking title.
 * The role travels in the environment, which is wiped right after it is read.
 *
 * Apache and php-fpm are the exception: they are real (entries 5 and 8 exec
 * the real binaries), because the web entry needs PHP to actually run.
 *
 * Run by hand (no role), each name answers --version like the real daemon and
 * otherwise fails the way the real one does for an unprivileged user.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <grp.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

/* --- the process tree -------------------------------------------------- */

typedef struct {
    int parent;          /* index of the parent entry, -1 = child of init */
    const char *path;    /* the copy of this binary to exec (sets comm) */
    const char *title;   /* argv[0]: what ps shows */
    uid_t uid;
    gid_t gid;
    const char *role;    /* "ssh", "http", "mysql", "redis", "idle" */
    const char *addr;    /* bind address */
    int port;
} svc_t;

static const svc_t SVCS[] = {
    /* 0 */ {-1, "/usr/sbin/cron", "/usr/sbin/cron -f -P", 0, 0, "idle", 0, 0},
    /* 1 */ {-1, "/usr/sbin/rsyslogd", "/usr/sbin/rsyslogd -n -iNONE", 104, 110, "idle", 0, 0},
    /* 2 */ {-1, "/usr/sbin/sshd", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", 0, 0, "ssh", "0.0.0.0", 22},
    /* 3 */ {2, "/usr/sbin/sshd", "sshd: deploy [priv]", 0, 0, "idle", 0, 0},
    /* 4 */ {3, "/usr/sbin/sshd", "sshd: deploy@notty", 1001, 1001, "idle", 0, 0},
    /* 5 */ {-1, "/usr/sbin/php-fpm8.1", "php-fpm: master process (/etc/php/8.1/fpm/php-fpm.conf)", 0, 0, "idle", 0, 0},
    /* 6 */ {5, "/usr/sbin/php-fpm8.1", "php-fpm: pool www", 33, 33, "idle", 0, 0},
    /* 7 */ {5, "/usr/sbin/php-fpm8.1", "php-fpm: pool www", 33, 33, "idle", 0, 0},
    /* 8 */ {-1, "/usr/sbin/apache2", "/usr/sbin/apache2 -k start", 0, 0, "http", "0.0.0.0", 80},
    /* 9 */ {8, "/usr/sbin/apache2", "/usr/sbin/apache2 -k start", 33, 33, "idle", 0, 0},
    /*10 */ {8, "/usr/sbin/apache2", "/usr/sbin/apache2 -k start", 33, 33, "idle", 0, 0},
    /*11 */ {-1, "/usr/sbin/mariadbd", "/usr/sbin/mariadbd", 114, 121, "mysql", "127.0.0.1", 3306},
    /*12 */ {-1, "/usr/bin/redis-server", "/usr/bin/redis-server 127.0.0.1:6379", 113, 120, "redis", "127.0.0.1", 6379},
};
#define NSVC ((int)(sizeof(SVCS) / sizeof(SVCS[0])))

static void wipe_env(void) {
    for (char **e = environ; e && *e; e++) memset(*e, 0, strlen(*e));
}

static void spawn(int idx);

static void spawn_children_of(int idx) {
    for (int i = 0; i < NSVC; i++)
        if (SVCS[i].parent == idx) spawn(i);
}

/* fork + drop to the entry's user + exec the copy with its title */
static void spawn(int idx) {
    const svc_t *s = &SVCS[idx];
    pid_t pid = fork();
    if (pid != 0) return;
    sigset_t none;
    sigemptyset(&none);
    sigprocmask(SIG_SETMASK, &none, NULL);
    setsid();
    if (s->uid != 0 || s->gid != 0) {
        gid_t groups[1] = {s->gid};
        setgroups(1, groups);
        if (setgid(s->gid) || setuid(s->uid)) _exit(1);
    }
    /* the web stack is real: php-fpm and apache run as themselves (they set
       their own titles and drop to www-data), so the CODE proxy's PHP runs */
    if (idx == 5) {
        char *a[] = {"/usr/sbin/php-fpm8.1", "-F", "--fpm-config", "/etc/php/8.1/fpm/php-fpm.conf", NULL};
        char *e[] = {"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", NULL};
        if (chdir("/")) {}
        execve(a[0], a, e);
        _exit(127);
    }
    if (idx == 8) {
        char *a[] = {"/bin/sh", "-c",
                     ". /etc/apache2/envvars && mkdir -p \"$APACHE_RUN_DIR\" \"$APACHE_LOCK_DIR\" "
                     "&& exec /usr/sbin/apache2 -k start", NULL};
        char *e[] = {"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", NULL};
        if (chdir("/")) {}
        execve(a[0], a, e);
        _exit(127);
    }
    char idxbuf[16];
    snprintf(idxbuf, sizeof idxbuf, "%d", idx);
    char *argv[] = {(char *)s->title, NULL};
    char *envp[] = {NULL, NULL};
    char envbuf[32];
    snprintf(envbuf, sizeof envbuf, "SVCD_IDX=%s", idxbuf);
    envp[0] = envbuf;
    if (chdir("/")) {}
    execve(s->path, argv, envp);
    _exit(127);
}

/* --- listeners ----------------------------------------------------------- */

static int listen_on(const char *addr, int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    inet_pton(AF_INET, addr, &sa.sin_addr);
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) || listen(fd, 64)) return -1;
    return fd;
}

static ssize_t read_some(int fd, char *buf, size_t n, int ms) {
    struct pollfd p = {fd, POLLIN, 0};
    if (poll(&p, 1, ms) <= 0) return -1;
    return read(fd, buf, n);
}

static void wr(int fd, const char *s, size_t n) {
    while (n > 0) {
        ssize_t w = write(fd, s, n);
        if (w <= 0) return;
        s += w;
        n -= (size_t)w;
    }
}
static void wrs(int fd, const char *s) { wr(fd, s, strlen(s)); }

static void serve_ssh(int c) {
    wrs(c, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n");
    char buf[2048];
    if (read_some(c, buf, sizeof buf, 10000) > 0) {
        /* a client that goes on to key exchange gets dropped like a failed kex */
        read_some(c, buf, sizeof buf, 2000);
    }
}

/* Nextcloud behind the load balancer (TLS ends there): apache only has :80,
   and a request that doesn't carry the public host gets Nextcloud's own
   untrusted-domain page, like any curl to localhost would. */
static void http_reply(int c, const char *status, const char *extra, const char *type, const char *body) {
    char date[64];
    time_t t = time(NULL);
    strftime(date, sizeof date, "%a, %d %b %Y %H:%M:%S GMT", gmtime(&t));
    char head[2048];
    int hlen = snprintf(head, sizeof head,
        "HTTP/1.1 %s\r\nDate: %s\r\nServer: Apache/2.4.52 (Ubuntu)\r\n%s"
        "Content-Length: %zu\r\nContent-Type: %s\r\n\r\n", status, date, extra, strlen(body), type);
    wr(c, head, (size_t)hlen);
    wrs(c, body);
}

static void serve_http(int c) {
    char buf[8192];
    ssize_t n = read_some(c, buf, sizeof buf - 1, 10000);
    if (n <= 0) return;
    buf[n] = 0;
    char method[16] = "GET", path[1024] = "/", host[256] = "";
    sscanf(buf, "%15s %1023s", method, path);
    for (char *h = buf; (h = strchr(h, '\n')); ) {
        h++;
        if (!strncasecmp(h, "Host:", 5)) { sscanf(h + 5, " %255[^\r\n:]", host); break; }
    }
    const char *nc_headers =
        "X-Content-Type-Options: nosniff\r\nX-Frame-Options: SAMEORIGIN\r\n"
        "X-Robots-Tag: noindex, nofollow\r\nReferrer-Policy: no-referrer\r\n"
        "Cache-Control: no-cache, no-store, must-revalidate\r\n";
    if (!strncmp(path, "/status.php", 11)) {
        http_reply(c, "200 OK", nc_headers, "application/json; charset=utf-8",
            "{\"installed\":true,\"maintenance\":false,\"needsDbUpgrade\":false,\"version\":\"29.0.7.1\","
            "\"versionstring\":\"29.0.7\",\"edition\":\"\",\"productname\":\"Nextcloud\",\"extendedSupport\":false}");
        return;
    }
    if (strcasecmp(host, "cloud.nordvale-logistics.com")) {
        http_reply(c, "400 Bad Request", nc_headers, "text/html; charset=UTF-8",
            "<!DOCTYPE html>\n<html class=\"ng-csp\" data-placeholder-focus=\"false\" lang=\"en\" data-locale=\"en\">\n"
            "<head>\n<meta charset=\"utf-8\">\n<title>Nextcloud</title>\n"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0, minimum-scale=1.0\">\n"
            "<link rel=\"icon\" href=\"/core/img/favicon.ico\">\n</head>\n<body id=\"body-login\">\n"
            "<div class=\"wrapper\"><div class=\"v-align\"><main>\n<div class=\"guest-box\">\n"
            "<h2>Access through untrusted domain</h2>\n\n"
            "<p>Please contact your administrator. If you are an administrator, edit the \"trusted_domains\" "
            "setting in config/config.php like the example in config.sample.php.</p>\n<br />\n"
            "<p>Further information how to configure this can be found in the "
            "<a href=\"https://docs.nextcloud.com/server/29/go.php?to=admin-trusted-domains\" "
            "target=\"_blank\" rel=\"noreferrer noopener\">documentation</a>.</p>\n"
            "</div>\n</main></div></div>\n</body>\n</html>\n");
        return;
    }
    if (!strncmp(path, "/login", 6)) {
        http_reply(c, "200 OK", nc_headers, "text/html; charset=UTF-8",
            "<!DOCTYPE html>\n<html class=\"ng-csp\" data-placeholder-focus=\"false\" lang=\"en\" data-locale=\"en\">\n"
            "<head>\n<meta charset=\"utf-8\">\n<title>Login - Nordvale Cloud</title>\n</head>\n"
            "<body id=\"body-login\">\n<div class=\"wrapper\"><div class=\"v-align\"><main>\n"
            "<div id=\"login\"></div>\n</main></div></div>\n</body>\n</html>\n");
        return;
    }
    http_reply(c, "302 Found",
        "Location: https://cloud.nordvale-logistics.com/login\r\n"
        "X-Content-Type-Options: nosniff\r\nX-Frame-Options: SAMEORIGIN\r\n",
        "text/html; charset=UTF-8", "");
}

static void serve_mysql(int c) {
    static unsigned conn_id = 3871;
    const char *ver = "5.5.5-10.6.23-MariaDB-0ubuntu0.22.04.1";
    unsigned char p[256];
    size_t i = 4;
    p[i++] = 10;
    memcpy(p + i, ver, strlen(ver) + 1); i += strlen(ver) + 1;
    unsigned id = conn_id++;
    memcpy(p + i, &id, 4); i += 4;
    for (int k = 0; k < 8; k++) p[i++] = (unsigned char)(33 + rand() % 90);
    p[i++] = 0;
    p[i++] = 0xfe; p[i++] = 0xf7;        /* capabilities (low) */
    p[i++] = 45;                         /* utf8mb4_general_ci */
    p[i++] = 2; p[i++] = 0;              /* status: autocommit */
    p[i++] = 0xff; p[i++] = 0x81;        /* capabilities (high) */
    p[i++] = 21;
    memset(p + i, 0, 6); i += 6;
    p[i++] = 0x1d; p[i++] = 0; p[i++] = 0; p[i++] = 0; /* mariadb ext caps */
    for (int k = 0; k < 12; k++) p[i++] = (unsigned char)(33 + rand() % 90);
    p[i++] = 0;
    const char *plugin = "mysql_native_password";
    memcpy(p + i, plugin, strlen(plugin) + 1); i += strlen(plugin) + 1;
    size_t len = i - 4;
    p[0] = len & 0xff; p[1] = (len >> 8) & 0xff; p[2] = 0; p[3] = 0;
    wr(c, (char *)p, i);
    char buf[1024];
    if (read_some(c, buf, sizeof buf, 10000) > 0) {
        /* out of connections since the OOM night: the pool is held by php-fpm */
        const char *msg = "Too many connections";
        unsigned char e[128];
        size_t j = 4;
        e[j++] = 0xff; e[j++] = 0x10; e[j++] = 0x04; /* 1040 */
        e[j++] = '#'; memcpy(e + j, "08004", 5); j += 5;
        memcpy(e + j, msg, strlen(msg)); j += strlen(msg);
        size_t el = j - 4;
        e[0] = el & 0xff; e[1] = 0; e[2] = 0; e[3] = 2;
        wr(c, (char *)e, j);
    }
}

/* redis 6.0 with requirepass (the password is in nextcloud's config.php);
   authenticated, it holds what nextcloud's file locking leaves there */
#define REDIS_PASS "Rd-7nV2qLx9pK4wT"
#define NC_PREFIX "8c5f1e2a9d0b7c34e6a1f9d2b8c07e5a/"
static const char *REDIS_KEYS[] = {
    NC_PREFIX "files/7b1d0e9f4c2a8e6d3b5f0a1c9e7d2b4f",
    NC_PREFIX "files/2e9c4a7f1b3d8e0c6a5f9b2d7e1c4a8f",
    NC_PREFIX "files/f0a3c8e1d6b2947e5c1a8f3d0b6e2c9a",
    NC_PREFIX "files/94d7b1e0a2c5f8e3d6b9a1c4e7f0d2b5",
    NC_PREFIX "memcache/richdocuments/wopi_discovery",
    NC_PREFIX "memcache/core/appconfig_lazy",
};
#define NKEYS ((int)(sizeof REDIS_KEYS / sizeof REDIS_KEYS[0]))
static const char *REDIS_CONF[][2] = {
    {"dbfilename", "dump.rdb"}, {"requirepass", REDIS_PASS}, {"masterauth", ""},
    {"unixsocket", "/var/run/redis/redis-server.sock"}, {"logfile", "/var/log/redis/redis-server.log"},
    {"pidfile", "/run/redis/redis-server.pid"}, {"maxmemory", "268435456"}, {"maxmemory-policy", "allkeys-lru"},
    {"timeout", "0"}, {"tcp-keepalive", "300"}, {"protected-mode", "yes"}, {"port", "6379"},
    {"databases", "16"}, {"save", "3600 1 300 100 60 10000"}, {"appendonly", "no"},
    {"bind", "127.0.0.1 -::1"}, {"dir", "/var/lib/redis"}, {"supervised", "systemd"},
};
#define NCONF ((int)(sizeof REDIS_CONF / sizeof REDIS_CONF[0]))

static void redis_bulk(int c, const char *s) {
    char head[32];
    snprintf(head, sizeof head, "$%zu\r\n", strlen(s));
    wrs(c, head); wrs(c, s); wrs(c, "\r\n");
}

static void redis_arr(int c, int n) {
    char head[32];
    snprintf(head, sizeof head, "*%d\r\n", n);
    wrs(c, head);
}

static int glob_match(const char *p, const char *s) {
    if (*p == 0) return *s == 0;
    if (*p == '*') return glob_match(p + 1, s) || (*s && glob_match(p, s + 1));
    return *s && (*p == '?' || *p == *s) && glob_match(p + 1, s + 1);
}

static int key_index(const char *k) {
    for (int i = 0; i < NKEYS; i++) if (!strcmp(REDIS_KEYS[i], k)) return i;
    return -1;
}

static int redis_reply(int c, int argc, char argv[][256], int *authed) {
    char *cmd = argv[0];
    for (char *q = cmd; *q; q++) if (*q >= 'a' && *q <= 'z') *q -= 32;
    char sub[32] = "";
    if (argc > 1) snprintf(sub, sizeof sub, "%s", argv[1]);
    if (!strcmp(cmd, "QUIT")) { wrs(c, "+OK\r\n"); return 0; }
    if (!strcmp(cmd, "AUTH")) {
        const char *pw = argc == 3 ? argv[2] : argv[1];
        if (argc < 2) wrs(c, "-ERR wrong number of arguments for 'auth' command\r\n");
        else if (!strcmp(pw, REDIS_PASS) && (argc == 2 || !strcmp(argv[1], "default"))) { *authed = 1; wrs(c, "+OK\r\n"); }
        else wrs(c, "-WRONGPASS invalid username-password pair or user is disabled.\r\n");
        return 1;
    }
    if (!*authed) {
        if (!strcmp(cmd, "HELLO"))
            wrs(c, "-NOAUTH HELLO must be called with the client already authenticated, otherwise the "
                   "HELLO AUTH <user> <pass> option can be used to authenticate the client and select "
                   "the RESP protocol version at the same time\r\n");
        else wrs(c, "-NOAUTH Authentication required.\r\n");
        return 1;
    }
    for (char *q = sub; *q; q++) if (*q >= 'a' && *q <= 'z') *q -= 32;  /* a copy: KEYS patterns keep their case */
    if (!strcmp(cmd, "PING")) wrs(c, "+PONG\r\n");
    else if (!strcmp(cmd, "SELECT") || !strcmp(cmd, "CLIENT")) wrs(c, "+OK\r\n");
    else if (!strcmp(cmd, "DBSIZE")) { char n[16]; snprintf(n, sizeof n, ":%d\r\n", NKEYS); wrs(c, n); }
    else if (!strcmp(cmd, "KEYS") || !strcmp(cmd, "SCAN")) {
        const char *pat = "*";
        if (!strcmp(cmd, "KEYS")) pat = argc > 1 ? argv[1] : "*";
        else for (int i = 2; i + 1 < argc; i++) if (!strcasecmp(argv[i], "MATCH")) pat = argv[i + 1];
        int n = 0;
        for (int i = 0; i < NKEYS; i++) n += glob_match(pat, REDIS_KEYS[i]);
        if (!strcmp(cmd, "SCAN")) { redis_arr(c, 2); redis_bulk(c, "0"); }
        redis_arr(c, n);
        for (int i = 0; i < NKEYS; i++) if (glob_match(pat, REDIS_KEYS[i])) redis_bulk(c, REDIS_KEYS[i]);
    }
    else if (!strcmp(cmd, "TYPE")) wrs(c, argc > 1 && key_index(argv[1]) >= 0 ? "+string\r\n" : "+none\r\n");
    else if (!strcmp(cmd, "EXISTS")) wrs(c, argc > 1 && key_index(argv[1]) >= 0 ? ":1\r\n" : ":0\r\n");
    else if (!strcmp(cmd, "TTL") || !strcmp(cmd, "PTTL")) {
        int k = argc > 1 ? key_index(argv[1]) : -1;
        char n[24];
        snprintf(n, sizeof n, ":%ld\r\n", k < 0 ? -2L : (long)(k < 4 ? 3600 - (time(NULL) % 3600) : 86400 - (time(NULL) % 86400))
                 * (!strcmp(cmd, "PTTL") && k >= 0 ? 1000 : 1));
        wrs(c, n);
    }
    else if (!strcmp(cmd, "GET")) {
        int k = argc > 1 ? key_index(argv[1]) : -1;
        if (k < 0) wrs(c, "$-1\r\n");
        else if (k < 4) redis_bulk(c, "1");
        else redis_bulk(c, k == 4 ? "a:1:{s:9:\"discovery\";i:1730851200;}" : "b:1;");
    }
    else if (!strcmp(cmd, "INFO"))
        redis_bulk(c, "# Server\r\nredis_version:6.0.16\r\nredis_git_sha1:00000000\r\nredis_git_dirty:0\r\n"
                      "redis_mode:standalone\r\nos:Linux\r\narch_bits:64\r\nmultiplexing_api:epoll\r\n"
                      "gcc_version:11.2.0\r\nprocess_id:412\r\ntcp_port:6379\r\nconfig_file:/etc/redis/redis.conf\r\n\r\n"
                      "# Clients\r\nconnected_clients:3\r\nblocked_clients:0\r\n\r\n"
                      "# Memory\r\nused_memory_human:1.21M\r\nmaxmemory_human:256.00M\r\nmaxmemory_policy:allkeys-lru\r\n\r\n"
                      "# Persistence\r\nloading:0\r\nrdb_bgsave_in_progress:0\r\nrdb_last_bgsave_status:ok\r\n\r\n"
                      "# Replication\r\nrole:master\r\nconnected_slaves:0\r\n\r\n"
                      "# Keyspace\r\ndb0:keys=6,expires=6,avg_ttl=2614034\r\n");
    else if (!strcmp(cmd, "CONFIG") && !strcmp(sub, "GET")) {
        const char *pat = argc > 2 ? argv[2] : "";
        int n = 0;
        for (int i = 0; i < NCONF; i++) n += glob_match(pat, REDIS_CONF[i][0]);
        redis_arr(c, 2 * n);
        for (int i = 0; i < NCONF; i++)
            if (glob_match(pat, REDIS_CONF[i][0])) { redis_bulk(c, REDIS_CONF[i][0]); redis_bulk(c, REDIS_CONF[i][1]); }
    }
    else if (!strcmp(cmd, "CONFIG") && !strcmp(sub, "SET")) {
        if (argc > 2 && !strcasecmp(argv[2], "dir")) wrs(c, "-ERR Changing directory: Permission denied\r\n");
        else wrs(c, "+OK\r\n");
    }
    else if (!strcmp(cmd, "SAVE")) wrs(c, "-ERR Background save already in progress\r\n");
    else if (!strcmp(cmd, "BGSAVE")) wrs(c, "+Background saving started\r\n");
    else if (!strcmp(cmd, "SET") || !strcmp(cmd, "FLUSHALL") || !strcmp(cmd, "FLUSHDB")) wrs(c, "+OK\r\n");
    else if (!strcmp(cmd, "DEL")) wrs(c, argc > 1 && key_index(argv[1]) >= 0 ? ":1\r\n" : ":0\r\n");
    else {
        char err[400];
        snprintf(err, sizeof err, "-ERR unknown command `%s`, with args beginning with: %s%s%s\r\n",
                 argv[0], argc > 1 ? "`" : "", argc > 1 ? argv[1] : "", argc > 1 ? "`, " : "");
        wrs(c, err);
    }
    return 1;
}

static void serve_redis(int c) {
    char buf[8192];
    static char argv[8][256];
    size_t have = 0;
    int authed = 0;
    for (;;) {
        ssize_t n = read_some(c, buf + have, sizeof buf - 1 - have, 30000);
        if (n <= 0) return;
        have += (size_t)n;
        buf[have] = 0;
        size_t pos = 0;
        for (;;) {
            char *start = buf + pos;
            int argc = 0;
            if (*start == '*') {
                /* *N\r\n then N x ($len\r\n data\r\n) */
                int want = atoi(start + 1);
                char *p = strstr(start, "\r\n");
                if (!p) break;
                p += 2;
                int ok = 1;
                for (int k = 0; k < want; k++) {
                    if (*p != '$') { ok = 0; break; }
                    int len = atoi(p + 1);
                    char *d = strstr(p, "\r\n");
                    if (!d || (size_t)(d + 2 + len + 2 - buf) > have) { ok = 0; break; }
                    d += 2;
                    if (argc < 8) { snprintf(argv[argc], 256, "%.*s", len < 255 ? len : 255, d); argc++; }
                    p = d + len + 2;
                }
                if (!ok) break;
                pos = (size_t)(p - buf);
            } else {
                char *nl = strchr(start, '\n');
                if (!nl) break;
                *nl = 0;
                char *tok = start, *save = NULL;
                while (argc < 8 && (tok = strtok_r(argc ? NULL : start, " \t\r", &save)))
                    snprintf(argv[argc++], 256, "%s", tok);
                pos = (size_t)(nl + 1 - buf);
            }
            if (argc && !redis_reply(c, argc, argv, &authed)) return;
        }
        memmove(buf, buf + pos, have - pos);
        have -= pos;
        if (have >= sizeof buf - 1) have = 0;
    }
}

static void serve(const svc_t *s) {
    int fd = listen_on(s->addr, s->port);
    if (fd < 0) for (;;) pause();
    signal(SIGCHLD, SIG_IGN);
    for (;;) {
        int c = accept(fd, NULL, NULL);
        if (c < 0) continue;
        if (fork() == 0) {
            close(fd);
            if (!strcmp(s->role, "ssh")) serve_ssh(c);
            else if (!strcmp(s->role, "http")) serve_http(c);
            else if (!strcmp(s->role, "mysql")) serve_mysql(c);
            else if (!strcmp(s->role, "redis")) serve_redis(c);
            close(c);
            _exit(0);
        }
        close(c);
    }
}

/* --- init ------------------------------------------------------------------ */

static volatile sig_atomic_t boot = 0;
static void on_usr1(int sig) { (void)sig; boot = 1; }
static void on_chld(int sig) { (void)sig; }

static int run_init(void) {
    sigset_t all, old;
    sigfillset(&all);
    sigprocmask(SIG_BLOCK, &all, &old);
    signal(SIGUSR1, on_usr1);
    signal(SIGCHLD, on_chld);
    int booted = 0;
    for (;;) {
        sigset_t wait_for;
        sigemptyset(&wait_for);
        sigsuspend(&wait_for);  /* any signal wakes us; SIGUSR1 sets boot */
        while (waitpid(-1, NULL, WNOHANG) > 0) {}
        if (boot && !booted) {
            booted = 1;
            spawn_children_of(-1);
        }
    }
}

/* --- run by hand ----------------------------------------------------------- */

static int by_hand(const char *name, int argc, char **argv) {
    int ver = 0;
    for (int i = 1; i < argc; i++)
        if (!strcmp(argv[i], "--version") || !strcmp(argv[i], "-v") || !strcmp(argv[i], "-V")) ver = 1;
    if (!strcmp(name, "init")) {
        if (ver) { puts("systemd 249 (249.11-0ubuntu3.12)\n+PAM +AUDIT +SELINUX +APPARMOR +IMA +SMACK +SECCOMP +GCRYPT +GNUTLS +OPENSSL +ACL +BLKID +CURL +ELFUTILS +FIDO2 +IDN2 -IDN +IPTC +KMOD +LIBCRYPTSETUP +LIBFDISK +PCRE2 -PWQUALITY -P11KIT -QRENCODE +BZIP2 +LZ4 +XZ +ZLIB +ZSTD -XKBCOMMON +UTMP +SYSVINIT default-hierarchy=unified"); return 0; }
        fputs("Couldn't find an alternative telinit implementation to spawn.\n", stderr); return 1;
    }
    if (!strcmp(name, "sshd")) {
        fputs("OpenSSH_8.9p1 Ubuntu-3ubuntu0.10, OpenSSL 3.0.2 15 Mar 2022\n", stderr);
        if (ver) return 1;
        if (argv[0][0] != '/') { fputs("sshd re-exec requires execution with an absolute path\n", stderr); return 255; }
        fputs("sshd: no hostkeys available -- exiting.\n", stderr); return 1;
    }
    if (!strcmp(name, "apache2")) {
        if (ver) { puts("Server version: Apache/2.4.52 (Ubuntu)\nServer built:   2024-07-17T18:57:26"); return 0; }
        fputs("[Fri Nov 06 00:00:00.000000 2026] [core:warn] [pid 1] AH00111: Config variable ${APACHE_RUN_DIR} is not defined\n"
              "apache2: Syntax error on line 80 of /etc/apache2/apache2.conf: DefaultRuntimeDir must be a valid directory, absolute or relative to ServerRoot\n", stderr);
        return 1;
    }
    if (!strcmp(name, "php-fpm8.1")) {
        if (ver) { puts("PHP 8.1.2-1ubuntu2.28 (fpm-fcgi) (built: Jun 14 2024 15:52:55)\nCopyright (c) The PHP Group\nZend Engine v4.1.2, Copyright (c) Zend Technologies\n    with Zend OPcache v8.1.2-1ubuntu2.28, Copyright (c), by Zend Technologies"); return 0; }
        fputs("ERROR: failed to open configuration file '/etc/php/8.1/fpm/php-fpm.conf': Permission denied (13)\nERROR: failed to load configuration file '/etc/php/8.1/fpm/php-fpm.conf'\nERROR: FPM initialization failed\n", stderr);
        return 78;
    }
    if (!strcmp(name, "mariadbd")) {
        if (ver) { puts("/usr/sbin/mariadbd  Ver 10.6.23-MariaDB-0ubuntu0.22.04.1 for debian-linux-gnu on aarch64 (Ubuntu 22.04)"); return 0; }
        fputs("2026-11-06  0:00:00 0 [Warning] Can't create test file /var/lib/mysql/cloud-prod-01.lower-test\n"
              "/usr/sbin/mariadbd: Can't change dir to '/var/lib/mysql/' (Errcode: 13 \"Permission denied\")\n"
              "2026-11-06  0:00:00 0 [ERROR] Aborting\n", stderr);
        return 1;
    }
    if (!strcmp(name, "redis-server")) {
        if (ver) { puts("Redis server v=6.0.16 sha=00000000:0 malloc=jemalloc-5.2.1 bits=64 build=a9df5e6b0d5b3e0e"); return 0; }
        fputs("Fatal error, can't open config file '/etc/redis/redis.conf': Permission denied\n", stderr);
        return 1;
    }
    if (!strcmp(name, "cron")) {
        fputs("cron: can't open or create /var/run/crond.pid: Permission denied\n", stderr); return 1;
    }
    if (!strcmp(name, "rsyslogd")) {
        if (ver) { puts("rsyslogd  8.2112.0 (aka 2021.12) compiled with:\n\tPLATFORM:\t\t\t\taarch64-unknown-linux-gnu\n\tFEATURE_REGEXP:\t\t\t\tYes\n\tGSSAPI Kerberos 5 support:\t\tYes\n\tFEATURE_DEBUG (debug build, slow code):\tNo"); return 0; }
        fputs("rsyslogd: cannot create '/run/rsyslogd.pid': Permission denied\nrsyslogd: run failed with error -2433 (see rsyslog.h or try https://www.rsyslog.com/e/2433 to learn what that number means)\n", stderr);
        return 1;
    }
    fprintf(stderr, "%s: permission denied\n", name);
    return 1;
}

int main(int argc, char **argv) {
    if (getpid() == 1) return run_init();
    const char *idx = getenv("SVCD_IDX");
    if (!idx) {
        char self[512] = {0};
        ssize_t n = readlink("/proc/self/exe", self, sizeof self - 1);
        const char *name = n > 0 ? (strrchr(self, '/') ? strrchr(self, '/') + 1 : self) : argv[0];
        return by_hand(name, argc, argv);
    }
    int i = atoi(idx);
    wipe_env();
    if (i < 0 || i >= NSVC) return 1;
    const svc_t *s = &SVCS[i];
    srand((unsigned)(time(NULL) ^ getpid()));
    spawn_children_of(i);
    signal(SIGCHLD, SIG_IGN);
    if (s->port) serve(s);
    for (;;) pause();
}
