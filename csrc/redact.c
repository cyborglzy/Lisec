/* Masks secret values in place (same length, so no allocation). */
#include <ctype.h>
#include <string.h>

static int match(const char *s, const char *key) {
    for (; *key; s++, key++)
        if (tolower((unsigned char)*s) != *key) return 0;
    return 1;
}

void redact(char *s) {
    static const char *keys[] = {"password", "passwd", "pwd", "secret", "token",
                                 "api_key", "apikey", "authorization", "private_key"};
    for (char *p = s; *p; p++) {
        for (size_t i = 0; i < sizeof keys / sizeof *keys; i++) {
            if (!match(p, keys[i])) continue;
            char *v = p + strlen(keys[i]);
            while (*v == '"' || *v == '\\' || *v == ' ') v++;
            if (*v != ':' && *v != '=') break;
            v++;
            while (*v == '"' || *v == '\\' || *v == ' ') v++;
            if (match(v, "bearer ")) v += 7;
            if (match(v, "basic ")) v += 6;
            while (*v && !strchr("\"\\ ,;&}\n", *v)) *v++ = '*';
            break;
        }
    }
}
