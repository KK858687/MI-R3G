/* SPDX-License-Identifier: GPL-2.0-only */
/* ALL filesystem and clock syscalls below are in-memory. The fixture NEVER
 * opens the real root, /etc, /tmp or any production path on the host. */
#define O_RDONLY 0x0001
#define O_WRONLY 0x0002
#define O_DIRECTORY 0x0004
#define O_NOFOLLOW 0x0008
#define O_CLOEXEC 0x0010
#define O_NONBLOCK 0x0020
#define O_CREAT 0x0040
#define O_EXCL 0x0080
#define AT_SYMLINK_NOFOLLOW 0x0100
#define S_IFDIR 0040000
#define S_IFREG 0100000
#define S_IFLNK 0120000
#define S_ISDIR(m) (((m) & 0170000) == S_IFDIR)
#define S_ISREG(m) (((m) & 0170000) == S_IFREG)
#define S_ISVTX 01000
#define F_WRLCK 1
#define F_UNLCK 2
#define F_GETLK 3
#ifndef CLOCK_MONOTONIC
#define CLOCK_MONOTONIC 11
#endif
struct flock { int l_type, l_whence, l_pid; };
struct statvfs { unsigned long f_flag; };
#define ST_RDONLY 1
struct boundary_stat {
    unsigned st_dev, st_ino, st_mode, st_uid, st_gid, st_nlink;
    long long st_size;
    struct timespec st_mtim, st_ctim;
};
struct boundary_node { struct boundary_stat st; char data[8193]; };
struct boundary_name { bool live; int parent, node; char name[64]; };
static struct {
    struct boundary_node nodes[128];
    struct boundary_name names[256];
    struct { bool live; int node; size_t position; } handles[128];
    int count, name_count;
    unsigned opens, creates, writes, renames, sync_files, sync_dirs, unlinks, links, randomness;
    bool fail_write, fail_file_sync, fail_after_rename_sync, fail_rename, fail_random, fail_close;
    bool renamed, grow_read, swap_named, wrong_uid, fail_health_clock, read_only_fs;
    int lease_pid, lease_type;
    char events[4096];
} disk;
static unsigned checks;
#define CHECK(x) do { checks++; if (!(x)) { fprintf(stderr, "storage:%d: %s\n", __LINE__, #x); abort(); } } while (0)
static void event(const char *value)
{ CHECK(strlen(disk.events) + strlen(value) + 1 < sizeof(disk.events)); strcat(disk.events, value); }
static int named(int parent, const char *name)
{
    for (int i = 0; i < disk.name_count; i++)
        if (disk.names[i].live && disk.names[i].parent == parent && !strcmp(disk.names[i].name, name)) return i;
    errno = ENOENT; return -1;
}
static int node_at(int parent, const char *name)
{ int i = named(parent, name); return i < 0 ? -1 : disk.names[i].node; }
static int add_name(int parent, const char *name, int node)
{
    CHECK(disk.name_count < 256 && strlen(name) < 64);
    int i = disk.name_count++;
    disk.names[i].live = true; disk.names[i].parent = parent; disk.names[i].node = node;
    strcpy(disk.names[i].name, name); return i;
}
static int add_node(int parent, const char *name, unsigned mode, const char *text)
{
    CHECK(disk.count < 128);
    int node = disk.count++;
    disk.nodes[node].st.st_dev = 1; disk.nodes[node].st.st_ino = (unsigned)node + 10;
    disk.nodes[node].st.st_mode = mode; disk.nodes[node].st.st_nlink = 1;
    if (text) { CHECK(strlen(text) < 8193); strcpy(disk.nodes[node].data, text); disk.nodes[node].st.st_size = (long long)strlen(text); }
    if (parent >= 0) add_name(parent, name, node);
    return node;
}
static int handle(int node)
{
    for (int i = 0; i < 128; i++) if (!disk.handles[i].live) {
        disk.handles[i].live = true; disk.handles[i].node = node; disk.handles[i].position = 0; return i + 100;
    }
    errno = EMFILE; return -1;
}
static int from_fd(int fd)
{ CHECK(fd >= 100 && fd < 228 && disk.handles[fd - 100].live); return disk.handles[fd - 100].node; }
static int boundary_open(const char *path, int flags, ...)
{ CHECK(!strcmp(path, "/") && (flags & O_DIRECTORY) && (flags & O_NOFOLLOW)); disk.opens++; return handle(0); }
static int boundary_openat(int parent_fd, const char *name, int flags, ...)
{
    int parent = from_fd(parent_fd), node = node_at(parent, name);
    CHECK(!strchr(name, '/') && (flags & O_NOFOLLOW)); disk.opens++;
    if (node >= 0 && (flags & O_CREAT) && (flags & O_EXCL)) { errno = EEXIST; return -1; }
    if (node < 0) {
        if (!(flags & O_CREAT)) return -1;
        va_list args; va_start(args, flags); unsigned mode = va_arg(args, unsigned); va_end(args);
        node = add_node(parent, name, S_IFREG | mode, ""); disk.creates++; event("create-file;");
    }
    if ((disk.nodes[node].st.st_mode & 0170000) == S_IFLNK) { errno = ELOOP; return -1; }
    if ((flags & O_DIRECTORY) && !S_ISDIR(disk.nodes[node].st.st_mode)) { errno = ENOTDIR; return -1; }
    return handle(node);
}
static int boundary_fstat(int fd, struct boundary_stat *st)
{ *st = disk.nodes[from_fd(fd)].st; return 0; }
static int boundary_fstatat(int parent_fd, const char *name, struct boundary_stat *st, int flags)
{
    CHECK(flags == AT_SYMLINK_NOFOLLOW);
    int node = node_at(from_fd(parent_fd), name);
    if (node < 0) return -1;
    *st = disk.nodes[node].st;
    if (disk.swap_named && !strcmp(name, "config.json")) st->st_ino += 100;
    return 0;
}
static int boundary_stat(const char *path, struct boundary_stat *st)
{
    CHECK(!strcmp(path, "/sbin/reboot")); memset(st, 0, sizeof(*st)); st->st_mode = S_IFREG | 0755;
    return 0;
}
static long long boundary_read(int fd, void *data, size_t length)
{
    int node = from_fd(fd); size_t *position = &disk.handles[fd - 100].position;
    size_t size = (size_t)disk.nodes[node].st.st_size;
    if (*position >= size) return 0;
    if (length > size - *position) length = size - *position;
    CHECK(size <= 8192); memcpy(data, disk.nodes[node].data + *position, length); *position += length;
    if (disk.grow_read && length) { disk.nodes[node].data[size] = ' '; disk.nodes[node].st.st_size++; disk.grow_read = false; }
    return (long long)length;
}
static long long boundary_write(int fd, const void *data, size_t length)
{
    int node = from_fd(fd); disk.writes++; event("write;");
    if (disk.fail_write) { errno = EIO; return -1; }
    size_t *position = &disk.handles[fd - 100].position;
    CHECK(*position + length < 8193); memcpy(disk.nodes[node].data + *position, data, length); *position += length;
    disk.nodes[node].st.st_size = (long long)*position; disk.nodes[node].st.st_mtim.tv_nsec++;
    return (long long)length;
}
static int boundary_close(int fd)
{
    (void)from_fd(fd); disk.handles[fd - 100].live = false;
    if (disk.fail_close) { errno = EIO; return -1; } return 0;
}
static int boundary_fsync(int fd)
{
    bool directory = S_ISDIR(disk.nodes[from_fd(fd)].st.st_mode);
    if (directory) { disk.sync_dirs++; event("fsync-dir;"); }
    else { disk.sync_files++; event("fsync-file;"); }
    if ((!directory && disk.fail_file_sync) || (directory && disk.renamed && disk.fail_after_rename_sync)) { errno = EIO; return -1; }
    return 0;
}
static int boundary_mkdirat(int fd, const char *name, unsigned mode)
{
    int parent = from_fd(fd);
    if (node_at(parent, name) >= 0) { errno = EEXIST; return -1; }
    add_node(parent, name, S_IFDIR | mode, NULL); disk.creates++; event("mkdir;"); return 0;
}
static int boundary_renameat(int from, const char *source, int to, const char *dest)
{
    int parent = from_fd(from), target = from_fd(to), old = named(parent, source), existing = named(target, dest);
    CHECK(old >= 0 && parent == target); disk.renames++; event("rename;");
    if (disk.fail_rename) { errno = EIO; return -1; }
    if (existing >= 0) { disk.nodes[disk.names[existing].node].st.st_nlink--; disk.names[existing].live = false; }
    strcpy(disk.names[old].name, dest); disk.renamed = true; return 0;
}
static int boundary_unlinkat(int parent_fd, const char *name, int flags)
{
    int i = named(from_fd(parent_fd), name); CHECK(flags == 0);
    if (i < 0) return -1;
    disk.nodes[disk.names[i].node].st.st_nlink--; disk.names[i].live = false; disk.unlinks++; event("unlink;"); return 0;
}
static int boundary_linkat(int from, const char *source, int to, const char *dest, int flags)
{
    int parent = from_fd(from), target = from_fd(to), node = node_at(parent, source);
    CHECK(flags == 0 && parent == target && node >= 0); disk.links++;
    if (node_at(target, dest) >= 0) { errno = EEXIST; return -1; }
    add_name(target, dest, node); disk.nodes[node].st.st_nlink++; event("link;"); return 0;
}
static int boundary_fcntl(int fd, int command, struct flock *lease)
{
    (void)from_fd(fd); CHECK(command == F_GETLK && lease->l_type == F_WRLCK);
    lease->l_type = disk.lease_type; lease->l_pid = disk.lease_pid; return 0;
}
static int boundary_clock(int id, struct timespec *out)
{ CHECK(id == CLOCK_MONOTONIC); out->tv_sec = 1000; out->tv_nsec = 0; return disk.fail_health_clock ? -1 : 0; }
static int boundary_statvfs(int fd, struct statvfs *out)
{ (void)from_fd(fd); out->f_flag = disk.read_only_fs ? ST_RDONLY : 0; return 0; }
static unsigned boundary_uid(void) { return disk.wrong_uid ? 1U : 0U; }
bool random_hex(char *out, size_t bytes)
{
    CHECK(bytes == 8); disk.randomness++;
    if (disk.fail_random) return false;
    snprintf(out, 17, "%016x", disk.randomness); return true;
}
#define stat boundary_stat
#define open boundary_open
#define openat boundary_openat
#define fstat boundary_fstat
#define fstatat boundary_fstatat
#define read boundary_read
#define write boundary_write
#define close boundary_close
#define fsync boundary_fsync
#define mkdirat boundary_mkdirat
#define renameat boundary_renameat
#define unlinkat boundary_unlinkat
#define linkat boundary_linkat
#define fcntl boundary_fcntl
#define clock_gettime boundary_clock
#define fstatvfs boundary_statvfs
#define geteuid boundary_uid
/* PRODUCTION_BOUNDARY */
static const char *const default_text = "{\"enabled\":false,\"mode\":\"daily\",\"time\":\"03:00\",\"date\":\"\",\"weekdays\":[]}";
static void reset(bool private_dirs)
{
    memset(&disk, 0, sizeof(disk));
    CHECK(add_node(-1, "", S_IFDIR | 0755, NULL) == 0);
    CHECK(add_node(0, "etc", S_IFDIR | 0755, NULL) == 1);
    CHECK(add_node(0, "tmp", S_IFDIR | 01777, NULL) == 2);
    CHECK(add_node(2, "r3g-ui", S_IFDIR | 0700, NULL) == 3);
    if (private_dirs) {
        CHECK(add_node(1, "r3g-ui", S_IFDIR | 0700, NULL) == 4);
        CHECK(add_node(4, "reboot-schedule", S_IFDIR | 0700, NULL) == 5);
    }
}
static void config_files(void)
{
    struct rs_config c;
    struct rs_state s = {.generation = 1};
    json_object *o = parse_json_request(default_text, strlen(default_text)); CHECK(o && rs_config_parse(o, &c));
    json_object *record = rs_state_json(&c, &s); CHECK(record);
    CHECK(add_node(5, "config.json", S_IFREG | 0600, default_text) >= 0);
    CHECK(add_node(5, "state.json", S_IFREG | 0600, json_object_to_json_string_ext(record, JSON_C_TO_STRING_PLAIN)) >= 0);
    json_object_put(o); json_object_put(record);
}
static void no_handles(void)
{ for (unsigned i = 0; i < 128; i++) CHECK(!disk.handles[i].live); }
int main(void)
{
    struct rs_store store;
    struct rs_config c;
    struct rs_state s;
    json_object *document = parse_json_request(default_text, strlen(default_text)); CHECK(document);
    reset(false); rs_store_init(&store); CHECK(rs_load(&store, &c, &s));
    CHECK(!c.enabled && c.mode == RS_DAILY && c.minute == 180 && disk.creates == 0 && disk.writes == 0);
    CHECK(rs_store_available(&store)); disk.read_only_fs = true; CHECK(!rs_store_available(&store));
    CHECK(rs_store_close(&store)); no_handles();

    /* GET/load never changes unsafe, malformed, missing-half or linked input. */
    for (unsigned bad = 0; bad < 12; bad++) {
        reset(true); config_files();
        int config = node_at(5, "config.json"), state = node_at(5, "state.json");
        if (bad == 0) disk.nodes[config].st.st_mode = S_IFLNK | 0600;
        if (bad == 1) disk.nodes[config].st.st_nlink = 2;
        if (bad == 2) disk.nodes[config].st.st_uid = 1;
        if (bad == 3) disk.nodes[config].st.st_mode = S_IFREG | 0644;
        if (bad == 4) disk.nodes[config].st.st_size = 4097;
        if (bad == 5) { strcpy(disk.nodes[config].data, "{\"enabled\":false,\"enabled\":true}"); disk.nodes[config].st.st_size = (long long)strlen(disk.nodes[config].data); }
        if (bad == 6) disk.nodes[state].st.st_size = 1;
        if (bad == 7) disk.nodes[5].st.st_mode = S_IFDIR | 0755;
        if (bad == 8) disk.nodes[4].st.st_mode = S_IFLNK | 0700;
        if (bad == 9) disk.grow_read = true;
        if (bad == 10) disk.swap_named = true;
        if (bad == 11) { int i = named(5, "state.json"); disk.names[i].live = false; }
        rs_store_init(&store); CHECK(!rs_load(&store, &c, &s));
        CHECK(disk.creates == 0 && disk.writes == 0 && disk.renames == 0 && disk.unlinks == 0);
        CHECK(rs_store_close(&store)); no_handles();
    }
    reset(true); config_files(); rs_store_init(&store); CHECK(rs_load(&store, &c, &s));
    CHECK(rs_write_file(&store, 0, document));
    CHECK(disk.sync_files == 1 && disk.renames == 1 && disk.sync_dirs == 1);
    const char *sync = strstr(disk.events, "fsync-file;"), *rename = strstr(disk.events, "rename;"), *dir = strstr(disk.events, "fsync-dir;");
    CHECK(sync && rename && dir && sync < rename && rename < dir);
    CHECK(rs_destination(&store, 0)); CHECK(rs_store_close(&store)); no_handles();
    for (unsigned fail = 0; fail < 5; fail++) {
        reset(true); config_files(); rs_store_init(&store); CHECK(rs_load(&store, &c, &s));
        if (fail == 0) disk.fail_write = true;
        if (fail == 1) disk.fail_file_sync = true;
        if (fail == 2) disk.fail_rename = true;
        if (fail == 3) disk.fail_after_rename_sync = true;
        if (fail == 4) disk.fail_random = true;
        CHECK(!rs_write_file(&store, 0, document));
        CHECK(disk.renames == (fail == 2 || fail == 3 ? 1U : 0U));
        if (fail != 3) CHECK(!disk.renamed);
        CHECK(rs_store_close(&store)); no_handles();
    }
    reset(false); rs_store_init(&store); CHECK(rs_load(&store, &c, &s));
    CHECK(rs_write_file(&store, 0, document));
    int parent = node_at(1, "r3g-ui"), directory = node_at(parent, "reboot-schedule");
    CHECK(parent >= 0 && directory >= 0 && (disk.nodes[parent].st.st_mode & 07777) == 0700 &&
          (disk.nodes[directory].st.st_mode & 07777) == 0700 && disk.sync_dirs >= 5);
    CHECK(rs_store_close(&store)); no_handles();

    reset(false); CHECK(rs_queue());
    int marker = node_at(3, "reboot"); CHECK(marker >= 0);
    CHECK(!strcmp(disk.nodes[marker].data, "1\n") && disk.nodes[marker].st.st_nlink == 1 && (disk.nodes[marker].st.st_mode & 07777) == 0600);
    CHECK(disk.links == 1 && disk.renames == 0); no_handles();
    reset(false); int old = add_node(3, "reboot", S_IFLNK | 0600, "preserve");
    CHECK(!rs_queue() && node_at(3, "reboot") == old && !strcmp(disk.nodes[old].data, "preserve")); no_handles();
    reset(false); disk.fail_file_sync = true; CHECK(!rs_queue() && node_at(3, "reboot") < 0); no_handles();

    /* Healthy heartbeat alone is not capability: POSIX lease PID and age must
     * match; no file creation or syscall write is allowed in the read probe. */
    for (unsigned unhealthy = 0; unhealthy < 5; unhealthy++) {
        reset(false); add_node(3, "watchdog.lock", S_IFREG | 0600, "");
        const char *json = unhealthy == 3 ? "{\"version\":1,\"pid\":4242,\"sequence\":1,\"updated_ms\":990000}" :
            "{\"version\":1,\"pid\":4242,\"sequence\":1,\"updated_ms\":999000}";
        add_node(3, "watchdog.json", S_IFREG | 0600, json);
        disk.lease_type = unhealthy == 1 ? F_UNLCK : F_WRLCK;
        disk.lease_pid = unhealthy == 2 ? 1234 : 4242;
        disk.fail_health_clock = unhealthy == 4;
        CHECK(rs_execution_available() == (unhealthy == 0));
        CHECK(disk.creates == 0 && disk.writes == 0 && disk.renames == 0); no_handles();
    }
    json_object_put(document);
    printf("reboot schedule memory-only dirfd/fsync/capability passed (%u assertions)\n", checks);
    return 0;
}
