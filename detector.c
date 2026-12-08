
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

#define MAX_FILE_SIZE (1024 * 1024)

/* Function 1: Calculate Shannon Entropy */
double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t freq[256] = {0};

    for (size_t i = 0; i < len; i++)
        freq[buf[i]]++;

    double entropy = 0.0;

    for (int i = 0; i < 256; i++)
    {
        if (freq[i] > 0)
        {
            double p = (double)freq[i] / (double)len;
            entropy -= p * log2(p);
        }
    }

    return entropy;
}


/* Function 2: Check whether a file looks encrypted */
int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL)
        return -1;

    struct stat st;

    if (lstat(path, &st) != 0)
        return -1;

    if (!S_ISREG(st.st_mode))
        return -1;

    int fd = open(path, O_RDONLY | O_NOFOLLOW);

    if (fd < 0)
        return -1;

    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
    {
        close(fd);
        return -1;
    }

    uint8_t *buffer = malloc(MAX_FILE_SIZE);

    if (buffer == NULL)
    {
        close(fd);
        return -1;
    }

    size_t total = 0;

    while (total < MAX_FILE_SIZE)
    {
        ssize_t n = read(fd, buffer + total,
                         MAX_FILE_SIZE - total);

        if (n < 0)
        {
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

    if (total == 0)
    {
        free(buffer);
        return 0;
    }

    double entropy = shannon_entropy(buffer, total);

    free(buffer);

    return (entropy >= threshold) ? 1 : 0;
}


/* Function 3: Scan a directory for encrypted files */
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

    if (dp == NULL)
    {
        close(dirfd);
        return 0;
    }

    size_t count = 0;
    struct dirent *entry;

    while (count < max && (entry = readdir(dp)) != NULL)
    {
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

        if (result == 1)
        {
            flagged[count] = path;
            count++;
        }
        else
        {
            free(path);
        }
    }

    closedir(dp);

    return count;
}

