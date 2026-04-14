#ifndef SECURE_SYSCALLS_H
#define SECURE_SYSCALLS_H

#include <sys/types.h>

typedef enum {
    SECURE_SUCCESS = 0,
    SECURE_DENIED = -1,
    SECURE_ERROR = -2
} SecureStatus;

int Secure_Open(const char *pathname, int flags, mode_t mode);


int Secure_Execve(const char *pathname, char *const argv[], char *const envp[]);

#endif 
