
#include "detector.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <dirent.h>
#include <fcntl.h>
#include <errno.h>
#include <time.h>

#define MAX_FILE_SIZE (1024 * 1024)
#define LOW_ENTROPY 5.5
#define HIGH_ENTROPY 7.0
#define TIME_WINDOW 60
#define MIN_CHANGED_FILES 3

typedef struct {
    char *path;
    double entropy;
    time_t timestamp;
} FileHistory;

static FileHistory history[4096];
static size_t history_count = 0;

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t freq[256] = {0};

    for (size_t i = 0; i < len; i++)
        freq[buf[i]]++;

    double entropy = 0.0;

    for (int i = 0; i < 256; i++) {
        if (freq[i] > 0) {
            double p = (double)freq[i] / (double)len;
            entropy -= p * log2(p);
        }
    }

    return entropy;
}

int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL)
        return -1;

    struct stat st;

    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return -1;

    int fd = open(path, O_RDONLY | O_NOFOLLOW);

    if (fd < 0)
        return -1;

    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    uint8_t *buffer = malloc(MAX_FILE_SIZE);

    if (buffer == NULL) {
        close(fd);
        return -1;
    }

    size_t total = 0;

    while (total < MAX_FILE_SIZE) {
        ssize_t n = read(fd, buffer + total, MAX_FILE_SIZE - total);

        if (n < 0) {
            if (errno == EINTR)
                continue;

            free(buffer);
            close(fd);
            return -1;
        }

        if (n == 0)
            break;

        total += (size_t)n;
    }

    close(fd);

    if (total == 0) {
        free(buffer);
        return 0;
    }

    double entropy = shannon_entropy(buffer, total);
    free(buffer);

    return entropy >= threshold ? 1 : 0;
}

/* Record entropy changes between directory scans. */
static void record_file(const char *path, double entropy, time_t now,
                        size_t *suspicious_count)
{
    for (size_t i = 0; i < history_count; i++) {
        if (strcmp(history[i].path, path) == 0) {
            if (history[i].entropy < LOW_ENTROPY &&
                entropy >= HIGH_ENTROPY &&
                now - history[i].timestamp <= TIME_WINDOW) {
                (*suspicious_count)++;
            }

            history[i].entropy = entropy;
            history[i].timestamp = now;
            return;
        }
    }

    if (history_count < 4096) {
        char *copy = malloc(strlen(path) + 1);
        if (copy == NULL)
            return;

        strcpy(copy, path);
        history[history_count].path = copy;
        history[history_count].entropy = entropy;
        history[history_count].timestamp = now;
        history_count++;
    }
}

/* Bonus API: returns 1 when multiple files show suspicious transitions. */
int directory_ransomware_suspected(const char *dir)
{
    if (dir == NULL)
        return 0;

    struct stat st;
    if (lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode))
        return 0;

    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (fd < 0)
        return 0;

    DIR *dp = fdopendir(fd);
    if (dp == NULL) {
        close(fd);
        return 0;
    }

    size_t suspicious_count = 0;
    struct dirent *entry;
    time_t now = time(NULL);

    while ((entry = readdir(dp)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;

        size_t needed = strlen(dir) + strlen(entry->d_name) + 2;
        char *path = malloc(needed);
        if (path == NULL)
            continue;

        snprintf(path, needed, "%s/%s", dir, entry->d_name);

        struct stat file_st;
        if (lstat(path, &file_st) == 0 && S_ISREG(file_st.st_mode)) {
            int file_fd = open(path, O_RDONLY | O_NOFOLLOW);

            if (file_fd >= 0) {
                uint8_t *buffer = malloc(MAX_FILE_SIZE);

                if (buffer != NULL) {
                    size_t total = 0;

                    while (total < MAX_FILE_SIZE) {
                        ssize_t n = read(file_fd, buffer + total,
                                         MAX_FILE_SIZE - total);

                        if (n < 0) {
                            if (errno == EINTR)
                                continue;
                            break;
                        }

                        if (n == 0)
                            break;

                        total += (size_t)n;
                    }

                    if (total > 0) {
                        double entropy = shannon_entropy(buffer, total);
                        record_file(path, entropy, now, &suspicious_count);
                    }

                    free(buffer);
                }

                close(file_fd);
            }
        }

        free(path);
    }

    closedir(dp);
    return suspicious_count >= MIN_CHANGED_FILES ? 1 : 0;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    struct stat st;

    if (lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode))
        return 0;

    int dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);

    if (dirfd < 0)
        return 0;

    DIR *dp = fdopendir(dirfd);

    if (dp == NULL) {
        close(dirfd);
        return 0;
    }

    size_t count = 0;
    struct dirent *entry;

    while (count < max && (entry = readdir(dp)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;

        size_t dir_len = strlen(dir);
        size_t name_len = strlen(entry->d_name);

        if (dir_len > SIZE_MAX - name_len - 2)
            continue;

        char *path = malloc(dir_len + name_len + 2);
        if (path == NULL)
            break;

        memcpy(path, dir, dir_len);
        path[dir_len] = '/';
        memcpy(path + dir_len + 1, entry->d_name, name_len + 1);

        int result = looks_encrypted(path, threshold);

        if (result == 1) {
            flagged[count++] = path;
        } else {
            free(path);
        }
    }

    closedir(dp);
    return count;
}

