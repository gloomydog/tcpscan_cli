#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <getopt.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>

#define MAX_THREADS 500

/* ---- Globals shared across threads ---- */
const char *g_ip;
int  g_timeout_ms = 500;

int *g_ports;        // ports to scan, sorted
int  g_num_ports;
int  g_next_index;   // next array index to hand out (shared cursor)
int *g_results;       // result for g_ports[i] is stored in g_results[i]

pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

/* ---- Comparator for qsort ---- */
int cmp_int(const void *a, const void *b) {
    return (*(int *)a - *(int *)b);
}

/* ---- Parse a spec like "1-1024,22,80,443" into a sorted port array ---- */
int parse_ports(const char *spec, int **out_ports) {
    int capacity = 64;
    int count = 0;
    int *ports = malloc(capacity * sizeof(int));

    char *copy = strdup(spec);
    char *token = strtok(copy, ",");

    while (token != NULL) {
        int a, b;
        if (sscanf(token, "%d-%d", &a, &b) == 2) {
            for (int p = a; p <= b; p++) {
                if (count >= capacity) { capacity *= 2; ports = realloc(ports, capacity * sizeof(int)); }
                ports[count++] = p;
            }
        } else if (sscanf(token, "%d", &a) == 1) {
            if (count >= capacity) { capacity *= 2; ports = realloc(ports, capacity * sizeof(int)); }
            ports[count++] = a;
        }
        token = strtok(NULL, ",");
    }
    free(copy);

    qsort(ports, count, sizeof(int), cmp_int);
    *out_ports = ports;
    return count;
}

/* ---- TCP connect scan, IPv4/IPv6 aware: 1=open, 0=closed, -1=filtered ---- */
int scan_port(const char *ip, int port, int timeout_ms) {
    struct sockaddr_storage addr; // large enough to hold either v4 or v6
    memset(&addr, 0, sizeof(addr));
    socklen_t addr_len;
    int family;

    struct in_addr  v4;
    struct in6_addr v6;

    if (inet_pton(AF_INET, ip, &v4) == 1) {
        family = AF_INET;
        struct sockaddr_in *a = (struct sockaddr_in *)&addr;
        a->sin_family = AF_INET;
        a->sin_port   = htons(port);
        a->sin_addr   = v4;
        addr_len = sizeof(struct sockaddr_in);
    } else if (inet_pton(AF_INET6, ip, &v6) == 1) {
        family = AF_INET6;
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)&addr;
        a->sin6_family = AF_INET6;
        a->sin6_port   = htons(port);
        a->sin6_addr   = v6;
        addr_len = sizeof(struct sockaddr_in6);
    } else {
        return -2; // invalid IP
    }

    int sock = socket(family, SOCK_STREAM, 0);
    if (sock < 0) return -1;

    int flags = fcntl(sock, F_GETFL, 0);
    fcntl(sock, F_SETFL, flags | O_NONBLOCK);

    int result = connect(sock, (struct sockaddr *)&addr, addr_len);
    if (result < 0 && errno != EINPROGRESS) {
        close(sock);
        return 0;
    }

    fd_set fdset;
    FD_ZERO(&fdset);
    FD_SET(sock, &fdset);
    struct timeval tv;
    tv.tv_sec  = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    result = select(sock + 1, NULL, &fdset, NULL, &tv);

    if (result > 0) {
        int so_error;
        socklen_t len = sizeof(so_error);
        getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_error, &len);
        close(sock);
        return (so_error == 0) ? 1 : 0;
    }
    close(sock);
    return -1; // timeout = filtered
}

/* ---- Worker thread ---- */
void *worker(void *arg) {
    (void)arg;
    while (1) {
        int idx;

        pthread_mutex_lock(&g_lock);
        if (g_next_index >= g_num_ports) {
            pthread_mutex_unlock(&g_lock);
            break;
        }
        idx = g_next_index++;
        pthread_mutex_unlock(&g_lock);

        int port = g_ports[idx];
        g_results[idx] = scan_port(g_ip, port, g_timeout_ms);
    }
    return NULL;
}

void print_usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [-p ports] [-t timeout_ms] [-j threads] <target_ip>\n"
            "  -p  Port spec (e.g. 1-1024, 22,80,443, 1-100,443. Default: 1-1024)\n"
            "  -t  Timeout in ms (default: 500)\n"
            "  -j  Number of parallel threads (default: 100)\n"
            "  Supports both IPv4 and IPv6\n",
            prog);
}

int main(int argc, char *argv[]) {
    const char *port_spec = "1-1024";
    int num_threads = 100;
    int opt;

    while ((opt = getopt(argc, argv, "p:t:j:")) != -1) {
        switch (opt) {
            case 'p': port_spec = optarg; break;
            case 't': g_timeout_ms = atoi(optarg); break;
            case 'j':
                num_threads = atoi(optarg);
                if (num_threads > MAX_THREADS) num_threads = MAX_THREADS;
                break;
            case '?':
                print_usage(argv[0]);
                return 1;
        }
    }

    if (optind >= argc) {
        print_usage(argv[0]);
        return 1;
    }

    g_ip = argv[optind];
    g_num_ports = parse_ports(port_spec, &g_ports);
    g_results = calloc(g_num_ports, sizeof(int));
    g_next_index = 0;

    printf("Starting scan on %s (%d ports, %d threads, %dms timeout)\n\n",
           g_ip, g_num_ports, num_threads, g_timeout_ms);
    printf("PORT     PROTOCOL   STATE\n");

    pthread_t threads[MAX_THREADS];
    for (int i = 0; i < num_threads; i++) pthread_create(&threads[i], NULL, worker, NULL);
    for (int i = 0; i < num_threads; i++) pthread_join(threads[i], NULL);

    /* g_ports is sorted, so printing by index gives port-number order */
    for (int i = 0; i < g_num_ports; i++) {
        if (g_results[i] == 1) {
            printf("%-8d %-10s open\n", g_ports[i], "tcp");
        } else if (g_results[i] == -1) {
            printf("%-8d %-10s filtered\n", g_ports[i], "tcp");
        }
    }

    free(g_ports);
    free(g_results);
    return 0;
}
