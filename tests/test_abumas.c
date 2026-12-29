/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 mo */
/* Unit tests for asn64_normalize and asn64_main; files, processes and die() are mocked at link time. */
#include <glob.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include "abumas.h"
#include "util.h"

enum { PIPE_READ = 100, PIPE_WRITE = 101, CHILD = 4242 };

static struct {
    const char *source;
    char read_path[64];
    char parents_path[64];
    Buf piped;
    Buf printed;
    int exit_code;
    int forks;
    int waits;
    char diagnostic[256];
    jmp_buf refused;
} mock;

static int failures;
static const char *current;

_Noreturn void __wrap_die(const char *format, ...) __attribute__((format(printf, 1, 2)));
uint8_t *__wrap_read_file(const char *path, size_t *len);
void __wrap_make_parents(const char *path);
int __wrap_pipe(int fd[2]);
pid_t __wrap_fork(void);
ssize_t __wrap_write(int fd, const void *data, size_t size);
ssize_t __real_write(int fd, const void *data, size_t size);
int __wrap_close(int fd);
int __real_close(int fd);
pid_t __wrap_waitpid(pid_t child, int *status, int options);
int __wrap_fputs(const char *text, FILE *stream);
int __real_fputs(const char *text, FILE *stream);
int __wrap_fflush(FILE *stream);
int __real_fflush(FILE *stream);

_Noreturn void __wrap_die(const char *format, ...) {
    va_list args;
    va_start(args, format);
    vsnprintf(mock.diagnostic, sizeof mock.diagnostic, format, args);
    va_end(args);
    longjmp(mock.refused, 1);
}

uint8_t *__wrap_read_file(const char *path, size_t *len) {
    snprintf(mock.read_path, sizeof mock.read_path, "%s", path);
    *len = strlen(mock.source);
    return (uint8_t *)xstrdup(mock.source);
}

void __wrap_make_parents(const char *path) { snprintf(mock.parents_path, sizeof mock.parents_path, "%s", path); }

int __wrap_pipe(int fd[2]) {
    fd[0] = PIPE_READ;
    fd[1] = PIPE_WRITE;
    return 0;
}

/* Always the parent side: no process starts. */
pid_t __wrap_fork(void) {
    mock.forks++;
    return CHILD;
}

ssize_t __wrap_write(int fd, const void *data, size_t size) {
    if (fd != PIPE_WRITE) return __real_write(fd, data, size);
    buf_add(&mock.piped, data, size);
    return (ssize_t)size;
}

int __wrap_close(int fd) { return fd == PIPE_READ || fd == PIPE_WRITE ? 0 : __real_close(fd); }

pid_t __wrap_waitpid(pid_t child, int *status, int options) {
    (void)options;
    mock.waits++;
    *status = mock.exit_code << 8;
    return child;
}

int __wrap_fputs(const char *text, FILE *stream) {
    if (stream != stdout) return __real_fputs(text, stream);
    buf_str(&mock.printed, text);
    return 0;
}

int __wrap_fflush(FILE *stream) { return stream == stdout ? 0 : __real_fflush(stream); }

static void check(int passed, const char *what) {
    if (passed) return;
    failures++;
    fprintf(stderr, "FAIL %s: %s\n", current, what);
}

static void setup(const char *name, const char *source) {
    current = name;
    free(mock.piped.data);
    free(mock.printed.data);
    memset(&mock, 0, sizeof mock);
    mock.source = source;
}

/* Run asn64_main; returns 1 when it refused through die(). */
static int refuses(int argc, char **argv, int *result) {
    if (setjmp(mock.refused)) return 1;
    *result = asn64_main(argc, argv);
    return 0;
}

static char *slurp(const char *path) {
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        fprintf(stderr, "missing fixture: %s\n", path);
        exit(1);
    }
    Buf buf = {0};
    char chunk[4096];
    size_t got;
    while ((got = fread(chunk, 1, sizeof chunk, file)) > 0) buf_add(&buf, chunk, got);
    fclose(file);
    return buf_take(&buf);
}

/* ---- asn64_normalize ---- */

static void test_fixture_normalizes_to_expected_text(const char *source_path) {
    char *expected_path = xformat("%.*s.expected", (int)(strlen(source_path) - 2), source_path);
    char *source = slurp(source_path);
    char *expected = slurp(expected_path);
    setup(source_path, "");
    if (setjmp(mock.refused)) {
        check(0, mock.diagnostic);
    } else {
        char *actual = asn64_normalize(source);
        check(strcmp(actual, expected) == 0, "normalized text differs");
        free(actual);
    }
    free(expected);
    free(source);
    free(expected_path);
}

/* The bytes named by every .byte row of the normalized text. */
static size_t emitted_bytes(const char *text, unsigned char *bytes, size_t cap) {
    size_t count = 0;
    for (const char *row = strstr(text, ".byte "); row; row = strstr(row, ".byte ")) {
        char *end;
        row += strlen(".byte ");
        do {
            long value = strtol(row, &end, 10);
            if (count < cap) bytes[count++] = (unsigned char)value;
            row = end + 1;
        } while (*end == ',');
        row = end;
    }
    return count;
}

#define STRING_CASE(name, operand, expected) {name, "LC0: .string " operand "\n", expected, sizeof expected - 1}

static const struct {
    const char *name, *source, *expected;
    size_t size;
} STRING_CASES[] = {
    STRING_CASE("string format", "\"%s\"", "%s\0"),
    STRING_CASE("string empty", "\"\"", "\0"),
    STRING_CASE("string octal escapes", "\"\\0007\\001\\177\\200\\377\"", "\x00\x37\x01\x7f\x80\xff\x00"),
    STRING_CASE("string letter escapes", "\"\\a\\b\\f\\n\\r\\t\\v\\\"\\\\\"", "\x07\x08\x0c\x0a\x0d\x09\x0b\x22\x5c\x00"),
    STRING_CASE("string list with comment", "\".rodata,#\", \"tail\" # comment", ".rodata,#\0tail\0"),
    STRING_CASE("string longer than a row", "\"0123456789abcdefghijkl\"", "0123456789abcdefghijkl\0"),
};

static void test_string_literal_lowers_to_exact_bytes(const char *name, const char *source, const char *expected, size_t size) {
    setup(name, "");
    if (setjmp(mock.refused)) {
        check(0, mock.diagnostic);
        return;
    }
    char *actual = asn64_normalize(source);
    unsigned char bytes[64];
    size_t count = emitted_bytes(actual, bytes, sizeof bytes);
    check(count == size && memcmp(bytes, expected, size) == 0, "emitted bytes differ");
    free(actual);
}

static const struct {
    const char *load;
    int padding;
} HAZARD_CASES[] = {{"lw $2,constant", 0}, {"lw $2,constant($0)", 0}, {"lw $2,constant($3)", 0}, {"lw $2,0($3)", 1},
                    {"lw $2,12", 1},       {"lw $2,0x80001234", 0},  {"li $2,0xaaaaaaab", 0},  {"li $2,0x10000", 1},
                    {"li $2,40000", 1}};

static void test_line_after_mflo_counts_every_emitted_instruction(const char *load, int padding) {
    setup(load, "");
    char *source = xformat(".set noreorder\nmflo $3\n%s\nmult $2,$2\n", load);
    if (setjmp(mock.refused)) {
        check(0, mock.diagnostic);
    } else {
        char *actual = asn64_normalize(source);
        const char *from = strstr(actual, "mflo $3");
        const char *to = from ? strstr(from, "mult $2,$2") : NULL;
        check(to != NULL, "mflo and mult missing");
        int nops = 0;
        for (const char *p = from; to && (p = strstr(p, "nop")) != NULL && p < to; p += 3) nops++;
        check(nops == padding, "nop padding differs");
        free(actual);
    }
    free(source);
}

/* ---- asn64_main ---- */

static void test_main_prints_normalized_stdin(void) {
    setup("main stdout from stdin", "li $2,1\n");
    char *expected = asn64_normalize(mock.source);
    char *argv[] = {NULL};
    int result = -1;
    check(!refuses(0, argv, &result) && result == 0, "did not succeed");
    check(strcmp(mock.read_path, "-") == 0, "did not read stdin");
    check(mock.printed.data && strcmp(mock.printed.data, expected) == 0, "printed text differs");
    check(mock.forks == 0, "started an assembler");
    free(expected);
}

static void test_main_pipes_normalized_source_to_assembler(void) {
    setup("main assembles", "li $2,1\n");
    char *expected = asn64_normalize(mock.source);
    char *argv[] = {"--as", "as", "-EB", "-G0", "x.s", "-o", "out/x.o"};
    int result = -1;
    check(!refuses(7, argv, &result) && result == 0, "did not succeed");
    check(strcmp(mock.read_path, "x.s") == 0, "did not read the source");
    check(strcmp(mock.parents_path, "out/x.o") == 0, "did not make the output parents");
    check(mock.forks == 1 && mock.waits == 1, "did not run one assembler");
    check(mock.piped.data && strcmp(mock.piped.data, expected) == 0, "piped text differs");
    check(mock.printed.len == 0, "printed to stdout");
    free(expected);
}

static void test_main_refuses_a_failed_assembler(void) {
    setup("main assembler failure", ".text\n");
    mock.exit_code = 1;
    char *argv[] = {"--as", "as", "x.s", "-o", "x.o"};
    int result = -1;
    check(refuses(5, argv, &result), "did not refuse");
    check(strstr(mock.diagnostic, "GNU as exited 1") != NULL, mock.diagnostic);
}

static struct {
    const char *name, *source, *diagnostic;
    int argc;
    char *argv[6];
} REFUSAL_CASES[] = {
    {"refuses string without operand", ".string\n", ".string", 0, {NULL}},
    {"refuses unsupported escape", ".string \"\\q\"\n", "unsupported escape", 0, {NULL}},
    {"refuses -G8", ".text\n", "-G8", 6, {"--as", "as", "-G8", "x.s", "-o", "x.o"}},
    {"refuses -g", ".text\n", "-g", 6, {"--as", "as", "-g", "x.s", "-o", "x.o"}},
    {"refuses flags without --as", ".text\n", "need --as", 1, {"-G0"}},
};

static void test_main_names_its_refusal(size_t index) {
    setup(REFUSAL_CASES[index].name, REFUSAL_CASES[index].source);
    int result = -1;
    check(refuses(REFUSAL_CASES[index].argc, REFUSAL_CASES[index].argv, &result), "did not refuse");
    check(strstr(mock.diagnostic, REFUSAL_CASES[index].diagnostic) != NULL, mock.diagnostic);
    check(mock.forks == 0, "started an assembler");
}

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

int main(void) {
    int tests = 0;
    glob_t fixtures;
    if (glob("tests/fixtures/*.s", 0, NULL, &fixtures) != 0) {
        fprintf(stderr, "no fixtures under tests/fixtures\n");
        return 1;
    }
    for (size_t i = 0; i < fixtures.gl_pathc; i++, tests++) test_fixture_normalizes_to_expected_text(fixtures.gl_pathv[i]);
    for (size_t i = 0; i < COUNT(STRING_CASES); i++, tests++)
        test_string_literal_lowers_to_exact_bytes(STRING_CASES[i].name, STRING_CASES[i].source, STRING_CASES[i].expected,
                                                  STRING_CASES[i].size);
    for (size_t i = 0; i < COUNT(HAZARD_CASES); i++, tests++)
        test_line_after_mflo_counts_every_emitted_instruction(HAZARD_CASES[i].load, HAZARD_CASES[i].padding);
    test_main_prints_normalized_stdin(), tests++;
    test_main_pipes_normalized_source_to_assembler(), tests++;
    test_main_refuses_a_failed_assembler(), tests++;
    for (size_t i = 0; i < COUNT(REFUSAL_CASES); i++, tests++) test_main_names_its_refusal(i);
    globfree(&fixtures);
    printf("%d tests, %d failed checks\n", tests, failures);
    return failures ? 1 : 0;
}
