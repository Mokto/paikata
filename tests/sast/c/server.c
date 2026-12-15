#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <sys/stat.h>
#include <unistd.h>

#define BACKUP_COMMAND "tar czf /var/backups/site.tgz /srv/site"
#define USAGE "usage: server [-v]\n"

static const char *default_root = "/srv/site";

void run_backup(const char *host, const char *dir)
{
    char command[256];
    const char *status = "uptime";
    snprintf(command, sizeof command, "rsync -a %s:%s /srv/mirror", host, dir);
    // ruleid: c-command-injection
    system(command);
    // ruleid: c-command-injection
    FILE *listing = popen(dir, "r");
    // ruleid: c-command-injection
    execl("/bin/sh", "sh", "-c", command, (char *)NULL);
    // ok: c-command-injection
    system("uptime");
    // ok: c-command-injection
    system(BACKUP_COMMAND);
    // ok: c-command-injection
    system(status);
    // ok: c-command-injection
    execl("/usr/bin/rsync", "rsync", "-a", dir, "/srv/mirror", (char *)NULL);
    pclose(listing);
}

void log_request(const char *message, const char *user)
{
    char line[128] = "";
    const char *banner = "ready\n";
    // ruleid: c-format-string
    printf(message);
    // ruleid: c-format-string
    fprintf(stderr, user);
    // ruleid: c-format-string
    syslog(LOG_INFO, message);
    // ruleid: c-format-string
    snprintf(line, sizeof line, user);
    // ok: c-format-string
    printf("%s\n", message);
    // ok: c-format-string
    fprintf(stderr, "user %s\n", user);
    // ok: c-format-string
    printf(USAGE);
    // ok: c-format-string
    syslog(LOG_INFO, "request from %s", user);
    // ok: c-format-string
    printf("ready\n");
    // ok: c-format-string
    printf(banner);
    read(0, line + 1, sizeof line - 2);
    // ruleid: c-format-string
    printf(line);
    // ok: c-format-string
    printf(_("No changes.\n"));
    // ok: c-format-string
    printf(user ? "yes\n" : "no\n");
}

void read_name(void)
{
    char name[64];
    char copy[64];
    char greeting[96];
    // ruleid: c-gets
    gets(name);
    // ok: c-gets
    fgets(name, sizeof name, stdin);
    // ruleid: c-unbounded-copy
    strcpy(copy, name);
    // ruleid: c-unbounded-copy
    strcat(greeting, name);
    // ruleid: c-unbounded-copy
    sprintf(greeting, "hello %s", name);
    // ruleid: c-unbounded-copy
    sscanf(name, "%s", copy);
    // ok: c-unbounded-copy
    strcpy(copy, "guest");
    // ok: c-unbounded-copy
    snprintf(greeting, sizeof greeting, "hello %s", name);
    // ok: c-unbounded-copy
    sprintf(greeting, "hello %.40s", name);
    // ok: c-unbounded-copy
    sprintf(greeting, "%d items", 3);
    // ok: c-unbounded-copy
    sscanf(name, "%63s", copy);
}

void prepare_files(const char *path)
{
    char template[] = "/tmp/upload-XXXXXX";
    // ruleid: c-insecure-temp-file
    char *scratch = tmpnam(NULL);
    // ruleid: c-insecure-temp-file
    mktemp(template);
    // ok: c-insecure-temp-file
    int fd = mkstemp(template);
    // ruleid: c-world-writable-permissions
    chmod(path, 0777);
    // ruleid: c-world-writable-permissions
    chmod(path, S_IRWXU | S_IRWXG | S_IRWXO);
    // ruleid: c-world-writable-permissions
    umask(0);
    // ok: c-world-writable-permissions
    chmod(path, 0644);
    // ok: c-world-writable-permissions
    chmod("/srv/shared", 01777);
    // ok: c-world-writable-permissions
    umask(022);
    // ok: c-world-writable-permissions
    mode_t previous = umask(0);
    umask(previous);
    if (access(path, W_OK) == 0) {
        // ruleid: c-access-check-race
        FILE *out = fopen(path, "w");
        fclose(out);
    }
    if (access(scratch, R_OK) != 0)
        return;
    // ruleid: c-access-check-race
    unlink(scratch);
    if (!access(default_root, F_OK)) {
        // ok: c-access-check-race
        unlink(default_root);
    }
    // ok: c-access-check-race
    FILE *log = fopen(default_root, "a");
    fclose(log);
    close(fd);
}
