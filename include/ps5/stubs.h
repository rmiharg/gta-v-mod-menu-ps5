#pragma once
#include <stdint.h>
#include <stddef.h>

// PS5 notification request structure
typedef struct {
    int type;
    int reqId;
    int priority;
    int msgId;
    int targetId;
    int userId;
    int unk1;
    int unk2;
    int appId;
    int errorNum;
    int unk3;
    char useIconImageUri;
    char message[1024];
    char iconUri[1024];
    char unk[1024];
} OrbisNotificationRequest;

// Stub declarations — these resolve at link time against PS5 libs
extern "C" {
    int sceKernelSendNotificationRequest(int device, OrbisNotificationRequest* req, size_t size, int blocking);
    
    // BSD sockets
    int socket(int domain, int type, int protocol);
    int connect(int sockfd, const void* addr, unsigned int addrlen);
    long send(int sockfd, const void* buf, unsigned long len, int flags);
    long recv(int sockfd, void* buf, unsigned long len, int flags);
    int close(int fd);
    
    // Memory
    void* memset(void* s, int c, unsigned long n);
    void* memcpy(void* dst, const void* src, unsigned long n);
    int snprintf(char* str, unsigned long size, const char* fmt, ...);
}

#define AF_INET 2
#define SOCK_STREAM 1
#define IPPROTO_TCP 6
