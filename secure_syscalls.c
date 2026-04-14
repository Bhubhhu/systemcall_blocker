#include "secure_syscalls.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>

#define DAEMON_SOCKET_PATH "/var/run/securesys.sock"

static int request_daemon_permission(const char* syscall_name, const char* target) {
    int sock = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sock < 0) return SECURE_ERROR;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, DAEMON_SOCKET_PATH, sizeof(addr.sun_path) - 1);

    if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        close(sock);
        return SECURE_ERROR; 
    }

    char payload[512];
    snprintf(payload, sizeof(payload), "%d|%d|%s|%s", getpid(), getuid(), syscall_name, target);
    
    send(sock, payload, strlen(payload), 0);

    char response[2] = {0};
    recv(sock, response, 1, 0);
    close(sock);

    return (response[0] == '1') ? SECURE_SUCCESS : SECURE_DENIED;
}

int Secure_Open(const char *pathname, int flags, mode_t mode) {
    if (pathname == NULL) return SECURE_ERROR;

    if (request_daemon_permission("sys_open", pathname) != SECURE_SUCCESS) {
        fprintf(stderr, "[UF-SCI] Security Violation: Access denied to %s\n", pathname);
        return SECURE_DENIED;
    }

    return open(pathname, flags, mode);
}

int Secure_Execve(const char *pathname, char *const argv[], char *const envp[]) {
    if (pathname == NULL) return SECURE_ERROR;

    if (request_daemon_permission("sys_execve", pathname) != SECURE_SUCCESS) {
        fprintf(stderr, "[UF-SCI] Security Violation: Execution denied for %s\n", pathname);
        return SECURE_DENIED;
    }

    return execve(pathname, argv, envp);
}
