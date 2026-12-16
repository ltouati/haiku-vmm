// SPDX-License-Identifier: MIT
// Zero-dependency Linux Wayland interactive test/demo app (speaks raw Wayland
// wire protocol + xdg-shell + wl_shm over WAYLAND_DISPLAY / XDG_RUNTIME_DIR).
// Draws an animated colorful gradient + interactive click marker, handles resize,
// logs received pointer/keyboard events, and exits cleanly on xdg_toplevel.close
// or Escape/q (or after --frames N for automated testing).

#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

static int send_wl(int fd, const uint8_t* data, size_t len, int pass_fd) {
    if (pass_fd < 0) {
        size_t sent = 0;
        while (sent < len) {
            ssize_t n = send(fd, data + sent, len - sent, MSG_NOSIGNAL);
            if (n <= 0) {
                if (n < 0 && errno == EINTR) continue;
                return -1;
            }
            sent += (size_t)n;
        }
        return 0;
    }
    struct iovec iov = {(void*)data, len};
    char cbuf[CMSG_SPACE(sizeof(int))];
    memset(cbuf, 0, sizeof(cbuf));
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &pass_fd, sizeof(int));
    return sendmsg(fd, &msg, MSG_NOSIGNAL) < 0 ? -1 : 0;
}

static int recv_exact(int fd, uint8_t* buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        struct iovec iov = {buf + got, len - got};
        char cbuf[128];
        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf;
        msg.msg_controllen = sizeof(cbuf);
        ssize_t n = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        // Close any ancillary fds (such as wl_keyboard.keymap) we don't need.
        for (struct cmsghdr* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
            if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
                size_t cnt = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
                for (size_t i = 0; i < cnt; ++i) {
                    int rfd = -1;
                    memcpy(&rfd, CMSG_DATA(c) + i * sizeof(int), sizeof(int));
                    if (rfd >= 0) close(rfd);
                }
            }
        }
        got += (size_t)n;
    }
    return 0;
}

static uint32_t read_u32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put_u32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF);
    p[3] = (uint8_t)((v >> 24) & 0xFF);
}

static size_t build_msg_u32s(uint8_t* out, uint32_t obj, uint16_t op, const uint32_t* args, size_t n) {
    size_t sz = 8 + n * 4;
    put_u32(out, obj);
    put_u32(out + 4, ((uint32_t)sz << 16) | op);
    for (size_t i = 0; i < n; ++i) put_u32(out + 8 + i * 4, args[i]);
    return sz;
}

static size_t build_bind(uint8_t* out, uint32_t reg, uint32_t name, const char* iface, uint32_t ver, uint32_t id) {
    size_t slen = strlen(iface) + 1;
    size_t padded = (slen + 3u) & ~3u;
    size_t sz = 8 + 4 + 4 + padded + 4 + 4;
    memset(out, 0, sz);
    put_u32(out, reg);
    put_u32(out + 4, ((uint32_t)sz << 16) | 0);
    put_u32(out + 8, name);
    put_u32(out + 12, (uint32_t)slen);
    memcpy(out + 16, iface, slen);
    put_u32(out + 16 + padded, ver);
    put_u32(out + 20 + padded, id);
    return sz;
}

static size_t build_set_str(uint8_t* out, uint32_t obj, uint16_t op, const char* s) {
    size_t slen = strlen(s) + 1;
    size_t padded = (slen + 3u) & ~3u;
    size_t sz = 8 + 4 + padded;
    memset(out, 0, sz);
    put_u32(out, obj);
    put_u32(out + 4, ((uint32_t)sz << 16) | op);
    put_u32(out + 8, (uint32_t)slen);
    memcpy(out + 12, s, slen);
    return sz;
}

static void render_frame(uint32_t* px, uint32_t w, uint32_t h, uint32_t frame, int cx, int cy) {
    for (uint32_t y = 0; y < h; ++y) {
        for (uint32_t x = 0; x < w; ++x) {
            uint8_t r = (uint8_t)((x * 255u / (w ? w : 1) + frame * 3u) & 0xFF);
            uint8_t g = (uint8_t)((y * 255u / (h ? h : 1)) & 0xFF);
            uint8_t b = (uint8_t)(160u - (r / 2u));
            // White border & Haiku yellow header stripe
            if (y < 24) { r = 0xFF; g = 0xCC; b = 0x00; }
            if (x < 3 || y < 3 || x + 3 >= w || y + 3 >= h) { r = 0xFF; g = 0xFF; b = 0xFF; }
            int dx = (int)x - cx;
            int dy = (int)y - cy;
            if (cx >= 0 && dx * dx + dy * dy <= 256) {
                r = 0xFF; g = 0x33; b = 0x55;
            }
            // Wayland XRGB8888 / Haiku B_RGB32 little-endian: 0xAARRGGBB
            px[y * w + x] = 0xFF000000u | ((uint32_t)r << 16) | ((uint32_t)g << 8) | b;
        }
    }
}

int main(int argc, char** argv) {
    int max_frames = 0;  // 0 = interactive until closed
    const char* title = "Linux Wayland on Haiku (RSL)";
    uint32_t width = 480;
    uint32_t height = 320;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--frames") == 0 && i + 1 < argc) max_frames = atoi(argv[++i]);
        else if (strcmp(argv[i], "--title") == 0 && i + 1 < argc) title = argv[++i];
        else if (strcmp(argv[i], "--width") == 0 && i + 1 < argc) width = (uint32_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--height") == 0 && i + 1 < argc) height = (uint32_t)atoi(argv[++i]);
    }

    const char* runtime = getenv("XDG_RUNTIME_DIR");
    const char* display = getenv("WAYLAND_DISPLAY");
    if (!runtime || !*runtime) runtime = "/run/user/0";
    if (!display || !*display) display = "wayland-0";

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) { perror("socket"); return 1; }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    int npath = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/%s", runtime, display);
    if (npath <= 0 || (size_t)npath >= sizeof(addr.sun_path)) {
        fprintf(stderr, "Wayland socket path too long\n");
        return 1;
    }
    if (connect(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        perror("connect wayland");
        return 1;
    }

    uint8_t msg[256];
    uint32_t reg_id = 2, sync_id = 3;
    uint32_t args[8];
    args[0] = reg_id;
    send_wl(fd, msg, build_msg_u32s(msg, 1, 1, args, 1), -1);
    args[0] = sync_id;
    send_wl(fd, msg, build_msg_u32s(msg, 1, 0, args, 1), -1);

    uint32_t g_comp = 0, g_shm = 0, g_xdg = 0, g_seat = 0, g_deco = 0;
    uint8_t rx[4096];
    for (;;) {
        if (recv_exact(fd, rx, 8) < 0) return 1;
        uint32_t oid = read_u32(rx);
        uint32_t sop = read_u32(rx + 4);
        uint16_t op = (uint16_t)(sop & 0xFFFF);
        size_t sz = (size_t)(sop >> 16);
        if (sz > sizeof(rx) || sz < 8) return 1;
        if (sz > 8 && recv_exact(fd, rx + 8, sz - 8) < 0) return 1;
        if (oid == reg_id && op == 0) {
            uint32_t name = read_u32(rx + 8);
            const char* iface = (const char*)(rx + 16);
            if (strcmp(iface, "wl_compositor") == 0) g_comp = name;
            else if (strcmp(iface, "wl_shm") == 0) g_shm = name;
            else if (strcmp(iface, "xdg_wm_base") == 0) g_xdg = name;
            else if (strcmp(iface, "wl_seat") == 0) g_seat = name;
            else if (strcmp(iface, "zxdg_decoration_manager_v1") == 0) g_deco = name;
        }
        if (oid == sync_id && op == 0) break;
    }
    if (!g_comp || !g_shm || !g_xdg) {
        fprintf(stderr, "Missing required Wayland globals\n");
        return 1;
    }

    uint32_t comp = 10, shm = 11, xdg = 12, seat = 13, deco_mgr = 14, ptr = 15, kb = 16;
    uint32_t surf = 20, xsurf = 21, tl = 22, deco = 23;
    send_wl(fd, msg, build_bind(msg, reg_id, g_comp, "wl_compositor", 4, comp), -1);
    send_wl(fd, msg, build_bind(msg, reg_id, g_shm, "wl_shm", 1, shm), -1);
    send_wl(fd, msg, build_bind(msg, reg_id, g_xdg, "xdg_wm_base", 2, xdg), -1);
    if (g_seat) {
        send_wl(fd, msg, build_bind(msg, reg_id, g_seat, "wl_seat", 5, seat), -1);
        args[0] = ptr; send_wl(fd, msg, build_msg_u32s(msg, seat, 0, args, 1), -1);
        args[0] = kb;  send_wl(fd, msg, build_msg_u32s(msg, seat, 1, args, 1), -1);
    }
    if (g_deco) {
        send_wl(fd, msg, build_bind(msg, reg_id, g_deco, "zxdg_decoration_manager_v1", 1, deco_mgr), -1);
    }

    args[0] = surf; send_wl(fd, msg, build_msg_u32s(msg, comp, 0, args, 1), -1);
    args[0] = xsurf; args[1] = surf; send_wl(fd, msg, build_msg_u32s(msg, xdg, 2, args, 2), -1);
    args[0] = tl; send_wl(fd, msg, build_msg_u32s(msg, xsurf, 1, args, 1), -1);
    if (g_deco) {
        args[0] = deco; args[1] = tl; send_wl(fd, msg, build_msg_u32s(msg, deco_mgr, 1, args, 2), -1);
    }
    send_wl(fd, msg, build_set_str(msg, tl, 2, title), -1);
    send_wl(fd, msg, build_set_str(msg, tl, 3, "rsl.wl_demo"), -1);
    send_wl(fd, msg, build_msg_u32s(msg, surf, 6, NULL, 0), -1); // initial commit

    uint32_t next_id = 100;
    uint32_t pool_id = 0, buf_id = 0;
    int memfd = -1;
    uint32_t* pixels = NULL;
    size_t buf_bytes = 0;
    uint32_t cur_w = 0, cur_h = 0;
    uint32_t frame_num = 0;
    int click_x = -1, click_y = -1;
    int pending_w = (int)width, pending_h = (int)height;
    int configured = 0;
    int running = 1;

    while (running) {
        struct pollfd pfd = {fd, POLLIN, 0};
        int pr = poll(&pfd, 1, configured ? 33 : 200);
        if (pr > 0 && (pfd.revents & POLLIN)) {
            if (recv_exact(fd, rx, 8) < 0) break;
            uint32_t oid = read_u32(rx);
            uint32_t sop = read_u32(rx + 4);
            uint16_t op = (uint16_t)(sop & 0xFFFF);
            size_t sz = (size_t)(sop >> 16);
            if (sz > sizeof(rx) || sz < 8) break;
            if (sz > 8 && recv_exact(fd, rx + 8, sz - 8) < 0) break;

            if (oid == tl && op == 0) {
                int32_t nw = (int32_t)read_u32(rx + 8);
                int32_t nh = (int32_t)read_u32(rx + 12);
                if (nw > 0 && nh > 0) {
                    pending_w = nw;
                    pending_h = nh;
                }
            } else if (oid == xsurf && op == 0) {
                uint32_t serial = read_u32(rx + 8);
                args[0] = serial;
                send_wl(fd, msg, build_msg_u32s(msg, xsurf, 4, args, 1), -1);
                configured = 1;
            } else if (oid == tl && op == 1) {
                printf("WL_DEMO_CLOSE_RECEIVED\n");
                fflush(stdout);
                running = 0;
            } else if (oid == ptr && op == 2) {
                click_x = (int32_t)read_u32(rx + 12) / 256;
                click_y = (int32_t)read_u32(rx + 16) / 256;
            } else if (oid == ptr && op == 3) {
                uint32_t btn = read_u32(rx + 16);
                uint32_t state = read_u32(rx + 20);
                printf("WL_DEMO_BUTTON btn=%#x state=%u\n", btn, state);
                fflush(stdout);
            } else if (oid == kb && op == 3) {
                uint32_t key = read_u32(rx + 16);
                uint32_t state = read_u32(rx + 20);
                printf("WL_DEMO_KEY key=%u state=%u\n", key, state);
                fflush(stdout);
                if (state == 1 && (key == 1 || key == 16)) { // ESC or Q
                    running = 0;
                }
            }
        }

        if (!configured || !running) continue;

        if ((uint32_t)pending_w != cur_w || (uint32_t)pending_h != cur_h || pixels == NULL) {
            if (buf_id) { send_wl(fd, msg, build_msg_u32s(msg, buf_id, 0, NULL, 0), -1); buf_id = 0; }
            if (pool_id) { send_wl(fd, msg, build_msg_u32s(msg, pool_id, 1, NULL, 0), -1); pool_id = 0; }
            if (pixels) { munmap(pixels, buf_bytes); pixels = NULL; }
            if (memfd >= 0) { close(memfd); memfd = -1; }

            cur_w = (uint32_t)pending_w;
            cur_h = (uint32_t)pending_h;
            buf_bytes = (size_t)cur_w * (size_t)cur_h * 4u;
            memfd = (int)syscall(SYS_memfd_create, "wl_demo", MFD_CLOEXEC);
            if (memfd < 0 || ftruncate(memfd, (off_t)buf_bytes) < 0) break;
            pixels = mmap(NULL, buf_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, memfd, 0);
            if (pixels == MAP_FAILED) { pixels = NULL; break; }

            pool_id = next_id++;
            buf_id = next_id++;
            args[0] = pool_id; args[1] = (uint32_t)buf_bytes;
            send_wl(fd, msg, build_msg_u32s(msg, shm, 0, args, 2), memfd);
            args[0] = buf_id; args[1] = 0; args[2] = cur_w; args[3] = cur_h; args[4] = cur_w * 4u; args[5] = 1;
            send_wl(fd, msg, build_msg_u32s(msg, pool_id, 0, args, 6), -1);
        }

        render_frame(pixels, cur_w, cur_h, frame_num++, click_x, click_y);
        args[0] = buf_id; args[1] = 0; args[2] = 0;
        send_wl(fd, msg, build_msg_u32s(msg, surf, 1, args, 3), -1);
        args[0] = 0; args[1] = 0; args[2] = cur_w; args[3] = cur_h;
        send_wl(fd, msg, build_msg_u32s(msg, surf, 9, args, 4), -1);
        send_wl(fd, msg, build_msg_u32s(msg, surf, 6, NULL, 0), -1);

        if (max_frames > 0 && (int)frame_num >= max_frames) {
            printf("WL_DEMO_FRAMES_DONE=%u\n", frame_num);
            fflush(stdout);
            break;
        }
    }

    if (pixels) munmap(pixels, buf_bytes);
    if (memfd >= 0) close(memfd);
    close(fd);
    return 0;
}
